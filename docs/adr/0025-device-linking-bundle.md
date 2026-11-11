<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0025 — The temporary bundle of device linking: layout, signature, invitation code, wire and provisioning

- Status: **Accepted** (2026-10-28, card PS-680): the security-lead review SL-R3 of card PS-592 approved it in round 2
  on 2026-10-25, and the user decided LV1, LV2, LV8, LV10 and LV11 on 2026-10-25 (section 7). Custom construction:
  **yes** (a new signed object of a temporary identity key, a new hash over it, a new node-side gate that opens a
  temporary intro queue, a new close proof, the layout of the provisioning payload, and the step-3 reply that carries
  the key the existing device lists). The amendments of cards PS-708 (2.8.6, the overflow batches), PS-714 (the A9
  failure rule, R12, R13, LV15), PS-727 (the recovery after a publication that may have reached a node, R17), PS-732
  (2.8.4 A1 without a pending state, R18, the scope of the ADR 0011 §2.6 linking bullet) and PS-972 (the value of step
  3 on each side, the account number of 2.4, 2.8.3 N8, 2.8.4, A6, T12, R6) were each approved by their security-lead
  review (SL-PS708 round 2, SL-PS714, SL-PS727 round 2, SL-PS732, SL-PS972-REV) and accepted with their card; none
  adds a primitive, and the PS-708 amendment adds a parsed payload that carries private write keys
  (custom-construction checklist, section 6 item 15). The history is in section 11.
- **Amends ADR 0011 §2.6** (the CB1 bypass bullet: the provisioning is no longer an exemption; it goes to a verified
  linking target, 2.8.1; and the scope of its linking bullet, 2.8.4 A1) and, by sentence, ADR 0021 §2.4, §2.7 and
  §2.13 (and §2.5 and §2.11), ADR 0013 row 16, ADR 0014 O3, and ADR 0014 §2.4 and §2.9 (section 8).
- Date: 2026-10-25
- Author: CE-PS592 (crypto-engineer) · Reviewer: security-lead (card PS-592)
- Spec: `docs/architecture/v1-design.md` §3.1 (`AccountId`, also for the temporary identity of the linking QR), §3.2
  (linking steps 1 to 4, the text invitation code, the check code, the text-code parser), §3.4 (secrets), §4.3 (64 KiB
  control plane), §4.5 (buckets, intro queue, replay window), §4.8 (what each actor learns), flow F06
- Inputs: the proposals D1 to D6 of SDK-PS024 in the PS-024 card note of 2026-10-25 (section 1.3 says what this ADR
  keeps and changes); ADR 0014 §2.4 ("Linking order") and open point O3; ADR 0021 §2.4, §2.5 ("Grant carriers between
  own devices"), §2.7 ("Linking a device", linking reserve, per-prefix share, limiter), §2.13; ADR 0001 §2.5 [A1] [A2]
  (`Seed::from_provisioning`, encrypting exits), §2.9 (canonical keys), §2.3 [A4] [A5] (registry, identity-key
  domains); ADR 0011 §2.1 to §2.5 (domains, non-collision) and §2.6 (CB1, the first-message frame, decrypt-then-bind);
  ADR 0012 AG1 to AG9 and §2.2; ADR 0013 rows 9, 13, 14, 16; ADR 0022 §2.6 ("Restore/link"); the code of
  `crates/crypto` (`intro_read_proof.rs`, `intro_queue_key.rs`, `account.rs`, `address.rs`, `write_grant.rs`,
  `secret_payload.rs`), `crates/core` (`frame.rs`, `padding.rs`) and `crates/node/src/intro` (`open_linking_queue`
  in `service/housekeeping.rs`)
- Versions: libsignal **v0.105.4**, commit `b2a5c30f3245c1bcad04b27b1e752a38321c793d` (crates `libsignal-protocol` and
  `libsignal-core` 0.1.0 at that commit, `Cargo.lock`); `sha2` **0.11.1**; `prost` **0.14.4**; `multiaddr` **0.19.1**
- Primitives: only `XEdDSA` (libsignal `calculate_signature` / `verify_signature`), SHA-256 (RustCrypto `sha2`), a
  libsignal PQXDH session (X25519 and Kyber1024) and libsignal key generation. Nothing new is derived with HKDF and no
  new primitive is introduced. Crockford base32 is an encoding, not a primitive (spec §3.6.4 already uses it).
- Non-goals: any code; the user interface of F06; the `DeviceList` merge mechanics of step 4 (ADR 0011 §2.6, ADR 0014
  §2.4); own-device sync (Phase 2); how a gateway forwards a request to another node (ADR 0014 O1); a linking path
  through a private network's gate (2.14).

## 1. Context

### 1.1 What is already fixed

- **Spec §3.2 step 1.** The new device generates a temporary identity and its bundle and shows a QR with
  {node address, temporary `AccountId`, bundle fingerprint, nonce}. It expires after 2 minutes and is single-use. A text
  invitation code with the same payload replaces the QR when there is no camera; it holds no secret. Both devices show
  a **check code**: the first 10 bytes of the temporary `AccountId` in Crockford base32 (16 characters in 4 groups of 4).
- **Spec §3.2 step 2.** The existing device downloads the bundle, checks the fingerprint against the code, computes the
  check code from the identity key of the bundle it fetched and checked (never from the code), refuses when the
  `AccountId` of the code is not the hash of that key, asks the user, requires the password or user presence, then
  opens a standard libsignal session and sends the provisioning (seed and nonce) as a normal libsignal message.
- **Spec §3.2 text-code parser.** One parser for the QR and the text form; a fixed maximum raw size checked first (the
  value belongs to the linking card); skips only space, tab, CR, LF and NBSP; accepts either case; refuses `I`, `L` and
  `O`; one canonical encoding: version prefix `psw1` and exact field lengths; a refusal never echoes the input.
- **Spec §3.1, ADR 0001 §2.9.** `AccountId = SHA-256("pigeon.account-id.v1" || identity_public_key)`, only from a
  validated canonical key, and the same rule for the temporary identity of the linking QR.
- **ADR 0021 §2.7.** Publishing the temporary bundle at the QR node opens a temporary intro queue keyed by the usual
  rule with the temporary `AccountId` and device id, bound to the device authentication key that the bundle carries;
  the node accepts the bundle and the binding only under the identity key whose hash is the temporary `AccountId`; the
  queue lives with the bundle (2 minutes plus a grace this ADR fixes) and draws on the linking reserve only; at most 2
  live temporary bundles per source prefix per node (user decision 2026-10-24, Q10); publication is rate-limited per
  requester prefix; the existing device writes the provisioning with `ReserveIntro` and `PutIntro`, padded to at least
  16 KiB, and it carries every grant the account holds; the new device reads with `ReadIntro`, proven by the temporary
  device key.
- **ADR 0014 §2.4.** The new device writes its real bundle only after a `DeviceList` that lists its key is stored, so
  the existing device publishes `DeviceList` v+1 first. How the existing device downloads the temporary bundle is open
  point O3. This ADR closes O3.
- **ADR 0001 §2.5.** `Seed::from_provisioning` reads exactly 64 canonical bytes; provisioning is an encrypting exit of
  the seed (the payload of a libsignal message), never a bytes getter.
- **ADR 0013 row 16.** The temporary identity follows row 14; the QR nonce is OS only (2.1).
- **ADR 0011 §2.6 (before this ADR).** The CB1 bypass bullet made the provisioning "the one exemption": no CB1 frame,
  never in a session record, never sends. This ADR replaces that exemption (2.8.1, section 8), because the step-3
  reply needs an authenticated channel back to the existing device (2.8.4).
- **Spec §4.8 and the clear envelope header** (`crates/core/src/envelope.rs`: version, sender identity key, sender
  device id). Every blob names its sender's account to the node that stores it; a libsignal `PreKeySignalMessage`
  also carries the sender identity key in clear. The adapted sealed sender, a v1 card of milestone M4 (card PS-1081;
  spec §1, decision-log row of 2026-11-08), removes the header.
- **Code.** `IntroService::open_linking_queue(account_id, device_id, device_key)` exists and trusts its caller ("call it
  only after the node verified that the temporary bundle is signed under the identity key whose SHA-256 is
  `account_id`"); `IntroReadProof::verify_for_account_bytes` verifies a read of a temporary queue from the raw account
  bytes (PS-582).

### 1.2 What was open (the PS-024 block)

SDK-PS024 found that no ADR fixed: D1 the bundle layout; D2 what is signed and the domain; D3 the QR payload and the
fingerprint; D4 the wire to publish and fetch the bundle; D5 the numeric values; D6 the provisioning layout. Card
PS-024 was blocked and split: this design card, then PS-594 (bundle, wire and node gate) and PS-024 (the flow).

### 1.3 What this ADR keeps and changes from D1 to D6

| Proposal | Decision here | Why |
|---|---|---|
| D1 fixed layout, strict length, no protobuf inside the signed bytes | Kept (2.2), 1 881 bytes | One encoding; the bundle travels as one opaque `bytes` field |
| D1 `u8 device_id` field (new device uses 1) | **Dropped**: the temporary device id is the constant 1 | A field that may hold only one value is a second encoding waiting to happen |
| D1 `nonce (16)` inside the bundle | **Moved out**: the nonce is only in the invitation code and inside the encrypted provisioning | Inside the bundle it would be public at the node and to every fetcher, and could no longer prove that a provisioning comes from someone who saw the code (2.8.3 check N4, threat T11) |
| D2 identity-key `XEdDSA` over `pigeon.linking-bundle.v1 \|\| account_id \|\| fields`, account id derived, no device-key signature | Kept (2.3) | ADR 0021 §2.7 asks for the identity key; a device-key proof of possession adds nothing (5, item 3) |
| D2 node check order | Kept in spirit, reordered so that counters and lookups come before any signature (2.6.1) | ADR 0014 §2.5: no signature work for what a counter refuses |
| D2 `VerifiedLinkingBundle` as the only argument of `open_linking_queue` | Kept (2.6.2) | The PS-582 obligation becomes a type |
| D3 `psw1`, node multiaddr, temporary `AccountId`, fingerprint, nonce; fingerprint `SHA-256("pigeon.linking-fingerprint.v1" \|\| bundle)` | Kept (2.4), with the binary layout, the Crockford rules and a length byte for the address | Spec §3.2 parser rules |
| D4 `PublishLinkingBundle` and `FetchLinkingBundle` on `/pigeon/mailbox/1` | Kept (2.5), plus **`CloseLinking`** with its own proof and challenge purpose | Spec §3.2 "withdrawn together with the QR"; the cap of 2 live bundles per prefix would otherwise block a quick retry for up to 3 minutes |
| D5 grace 60 s, rate 10/h burst 5, text 512 bytes, nonce 16, cap 4 KiB | Grace 60 s, rate 10/h burst 5, nonce 16 kept; **text 1 024 bytes** (512 is below the largest canonical code, 542 characters); **exact length 1 881** instead of a 4 KiB cap; **global live cap derived from the reserve**; all in section 7 for the user | 2.4, 2.6.6 |
| D6 version, seed at offset 1, nonce, grants; inside a `PreKeySignalMessage` | Kept with: a total count, the sender address in binary, a canonical order; carried as the payload of the ADR 0011 §2.6 first-message frame; **always padded to the 256 KiB bucket** | 2.8 |
| (not in D1 to D6) | The node refuses a temporary bundle whose `AccountId` is a stored account, and a second bundle for a live temporary `AccountId` | Defence in depth for the "binding wins over the custodian" rule of `queue_owner` (2.6.1 step 10) |
| (not in D1 to D6) | The provisioning is a CB1 session start to a **verified linking target**, replacing the ADR 0011 §2.6 exemption; the step-3 reply returns on that session | The key that enters `DeviceList` v+1 needs a channel bound to the device whose check code the user confirmed (2.8.1, 2.8.4) |
| (not in D1 to D6) | Which network and address the code names is left to the user, with a recommendation | The new device cannot pass a private network's gate (2.14) |

## 2. Decision

### 2.1 The values of one linking

Every value below is made by the **new device** for one invitation, lives in its memory only (never on disk, never in
SQLCipher, never in a log), and is wiped when the invitation ends (close, expiry, refusal, or the end of step 3). A
restart of the app ends the invitation; the user starts again.

| Value | Length | Made by | Randomness (ADR 0013) | Public? |
|---|---|---|---|---|
| Temporary identity key pair | 32 + 33 | libsignal `IdentityKeyPair` generation | row 14 (OS, through the aborting generator) | public half in the bundle |
| Temporary device authentication key pair | 32 + 33 | `TemporaryDeviceAuthKey::generate` (its own type, never a `DeviceAuthKey`: no conversion, no sealing; PS-750) | row 9, **OS only**: no profile of the account exists on a device before it is linked | public half in the bundle |
| Registration id | `u32` in `1..=0x3FFC` | `RegistrationId::generate` | row 13 | in the bundle |
| Signed prekey and Kyber prekey (ids, key pairs, signatures by the temporary identity) | as libsignal | `generate_static_prekeys_with_registration_id` (no one-time prekey) | rows 13 and 14 | in the bundle |
| Linking nonce | 16 | OS generator, aborting draw path (`random::fill`) | row 16, **OS only** (below) | in the code and inside the encrypted provisioning only |
| Temporary `AccountId` | 32 | `AccountId::of(temporary identity public key)` | derived | in the code |
| Temporary device id | 1 | the constant `LINKING_DEVICE_ID = 1` | — | implied |

- **Why the nonce is OS only.** ADR 0013 row 16 allowed a hedge with `HK` "if the new device's profile is unlocked".
  The profile is made only by linking, so `HK` never exists at that moment. Hedging the nonce alone with another
  profile's key would add nothing: if the generator were broken, the temporary key pairs (row 14, not hedged in v1)
  would already be broken. No HKDF domain is registered for it.
- **Why a constant device id.** The temporary identity has no `DeviceList`; the id only has to name the queue
  (`SHA-256("pigeon.intro-queue-key.v1" || account_id || 0x01)`), the libsignal address and the responder of CB1. A
  request that names a temporary account with any other device id finds no binding (`DENIED`).
- **One type, one signer (requirement on PS-594).** `pigeon-crypto` holds these values in one secret type,
  `TemporaryIdentity` (zeroized on drop; no `Clone`, `Debug`, `Display`, `Serialize`, wrap, store or bytes getter;
  `trybuild` tests). It is the **only** type that can sign `pigeon.linking-bundle.v1`. The account identity
  (`Seed::identity()`, `IdentityPrivateKey`) has no function that signs it, so an existing device can never sign a
  linking bundle under the account key (which would name the real `AccountId`). `TemporaryIdentity` is never built
  from a seed. Its zeroize-on-drop is proven by a compile-time test bound to the **types of its fields** (each field
  type must implement `ZeroizeOnDrop`, as for the CB1 secret types, ADR 0011 §2.6), never by a hand-written marker
  implementation on the outer type. Besides the bundle, the temporary device key signs the
  read proof and the close proof of the temporary queue (2.6), and the confirm of 2.6.8; in `pigeon-crypto`
  `TemporaryIdentity` has a third exit for it, `sign_linking_confirm`, over the bytes of 2.6.8 for the queue key it
  derives itself, (temporary account, 1), and nothing else; the node verifies through `DeviceAuthPublicKey`.
- **The temporary session record** (2.8.1) is memory only on both devices, a secret type under the same rules, and is
  never written to the session store, SQLCipher or a log.
- **Residual (ADR 0001 §3, [A1] and [A15]).** libsignal's own prekey and session records at `b2a5c30`, and its internal
  copies of decrypted plaintext around `message_decrypt`, are not wiped by libsignal. The temporary signed and Kyber
  private keys live in Pigeon's wiped secret blocks until a session is opened; the copies inside libsignal stores
  during the open, and the libsignal state of the temporary session, are outside Pigeon's control. Process hardening
  (spec §3.4 invariant 4) is the backstop, as for every session.

### 2.2 `LinkingBundle` version 1

Fixed layout, every integer big-endian, **exactly 1 881 bytes**; any other length is refused before a field is read.

| Offset | Bytes | Field | Rule |
|---|---|---|---|
| 0 | 1 | `version` | `0x01`; any other value refused |
| 1 | 33 | `identity_public_key` | temporary identity, `0x05 \|\| 32`, canonical (ADR 0001 §2.9) |
| 34 | 33 | `device_auth_public_key` | temporary device key, `0x05 \|\| 32`, canonical |
| 67 | 4 | `registration_id` | `1..=0x3FFC` |
| 71 | 4 | `signed_prekey_id` | any `u32` |
| 75 | 33 | `signed_prekey` | `0x05 \|\| 32`, canonical |
| 108 | 64 | `signed_prekey_signature` | `XEdDSA` by the temporary identity over the 33 `signed_prekey` bytes (libsignal's message), `s < L` |
| 172 | 4 | `kyber_prekey_id` | any `u32` |
| 176 | 1 569 | `kyber_prekey` | type byte `0x08` (Kyber1024, ADR 0012 V8) and length; nothing else checked |
| 1 745 | 64 | `kyber_prekey_signature` | `XEdDSA` by the temporary identity over the 1 569 `kyber_prekey` bytes, `s < L` |
| 1 809 | 8 | `created_at_ms` | milliseconds since the Unix epoch on the new device's clock |
| 1 817 | 64 | `bundle_signature` | `XEdDSA` by the temporary identity over the signed bytes of 2.3, `s < L` |

- There is no `account_id` field: every reader derives it from `identity_public_key` (2.3). There is no device id
  field (2.1), no one-time prekey (2.8.1), no nonce (1.3) and no version counter (a temporary identity publishes one
  bundle).
- Every field has a fixed place and the `XEdDSA` scalars must be canonical, so one bundle has exactly one byte
  encoding. The bytes that travel are the bytes that are signed (offsets 0 to 1 816) plus the signature; the verifier
  still rebuilds the signed message from the parsed fields (ADR 0011 §2.1), which here yields the same bytes.
- The Kyber key gets no check beyond its type byte and length (no coefficient range check), the posture of the ADR
  0014 device bundle and of `bundle_wire`: a malformed key makes the existing device's encapsulation fail or produce a
  provisioning nobody can open, which harms only the publisher's own invitation.
- The layout reuses the field set of the ADR 0014 §2.6 device bundle without its account, device id and version
  fields and with `created_at_ms` added, so the existing canonical checks (`curve_key`,
  `bundle_wire::kyber_public_key`) apply unchanged.

### 2.3 What is signed, and by which key

```text
pigeon.linking-bundle.v1 || account_id (32) || bundle[0 .. 1817]
```

24 + 32 + 1 817 = **1 873 bytes**, signed with `XEdDSA` by the temporary identity key.

- **Domain** `pigeon.linking-bundle.v1` (24 ASCII bytes, no NUL, no length prefix): a signing domain of the
  **identity-key kind** (ADR 0001 [A5]), because the key that signs it is a libsignal identity key that also signs the
  two libsignal prekey messages (`0x05 ||` and `0x08 ||` prefixes). It starts with `p` (`0x70`), so it is never a
  libsignal key-type byte (ADR 0011 §2.3 (b)); it starts with `pig`, so it is never a protobuf message (§2.3 (c)); no
  registered string starts with `pigeon.l`, so it is prefix-free against every registered domain.
- **`account_id` is derived, never received**: `SHA-256("pigeon.account-id.v1" || identity_public_key)` computed by
  the verifier from the canonical key at offset 1, after the canonical check (ADR 0001 §2.9). It is in the signed bytes
  for the context binding of ADR 0011 §2.1. No request carries it for a publish, so there is no "claimed versus
  derived" comparison to get wrong.
- **Why the identity key and not the device key.** ADR 0021 §2.7 requires the bundle to be signed under the identity
  key whose hash is the temporary `AccountId`: the `AccountId` commits to that key and to nothing else, so only that
  key can tie the device key and the prekeys to the id the code names.
- **Why no signature by the temporary device key.** A publisher that puts in a device key it does not hold binds a
  queue that nobody can read, under an `AccountId` that only it can sign for. Nobody else is harmed, so a proof of
  possession at publish time buys nothing; possession is proven at every `ReadIntro` and `CloseLinking`.
- **Why no ML-DSA signature.** ADR 0012 §2.8 dual-signs long-lived public records against a future forger. A linking
  bundle is useful for at most 120 s plus the grace; a forgery would have to be made within those minutes, and the
  temporary identity has no post-quantum key. The confidentiality of the provisioning is post-quantum through PQXDH
  (the Kyber prekey of the bundle), which is the property that matters after the fact.
- **What the temporary identity signs, in total:** its signed prekey, its Kyber prekey (both libsignal's messages) and
  this domain. Nothing else.

### 2.4 Fingerprint, invitation code and check code

**Fingerprint.**

```text
fingerprint = SHA-256("pigeon.linking-fingerprint.v1" || bundle (1881))
```

A hash prefix of 29 ASCII bytes over a fixed-length input (no length prefix needed, one input has one encoding). It
pins the exact published bytes, signature included. Given the derived `AccountId` check it is redundant against a
forger without the temporary identity key, by design: it is the spec's commitment, it makes the existing device's
first check a cheap byte comparison, and it stops a node from serving any other bundle the same key might have
signed.

**Binary payload of the code** (the bytes after the version prefix):

| Offset | Bytes | Field | Rule |
|---|---|---|---|
| 0 | 1 | `len(node_address)` | `1..=255` |
| 1 | n | `node_address` | binary multiaddr (`multiaddr` 0.19.1), canonical: it re-encodes to exactly these bytes; its **last** component is `/p2p/<peer id>` and that peer id parses |
| 1 + n | 32 | `temporary_account_id` | |
| 33 + n | 32 | `fingerprint` | |
| 65 + n | 16 | `linking_nonce` | |

Total `81 + n` bytes, at most 336. The order follows spec §3.2 step 1. Which network the node belongs to, and which
transport the address uses, is decided in 2.14 (option (a), LV11): the layout above is that option. In every
option the final `/p2p` peer id is what authenticates the node (E2); the rest of the address is a hint.

**Text form, which is also the QR content.** `psw1` followed by the Crockford base32 encoding of the binary payload:
the payload read as a big-endian bit string, 5 bits per symbol, the alphabet `0123456789ABCDEFGHJKMNPQRSTVWXYZ`, the
last symbol padded with zero bits, no check symbol. The writer emits upper case (so a QR uses the alphanumeric mode)
and may group symbols with spaces for display. The QR carries the same string, so there is one parser.

**Parser** (spec §3.2; implemented once, in the core/SDK linking code, PS-024):

1. Refuse a raw input longer than **1 024 bytes** (value LV3) before looking at it.
2. Drop space, tab, CR, LF and NBSP (U+00A0) only; every other character outside the alphabet (either case) is
   refused, `I`, `L`, `O` and `U` included (no folding). The prefix characters are in the alphabet.
3. The first four kept characters must be `psw1` in either case.
4. Decode the rest in either case. With `s` symbols the decoded length is `floor(5s / 8)`; refuse when
   `s != ceil(8 * floor(5s / 8) / 5)` (a whole symbol of padding) or when a padding bit is not zero. So one payload has
   one text form, up to case and separators.
5. Check the fields on the decoded bytes: the length byte in `1..=255`, total length exactly `81 + n`, the canonical
   multiaddr with a final `/p2p` peer id.
6. A refusal says only "this is not a valid linking code"; it never echoes the input or a part of it.

**Check code** (spec §3.2): the first 10 bytes of the temporary `AccountId` in Crockford base32, 16 characters in 4
groups of 4, with the function of the account number (spec §3.6.4). The new device computes it from its own key; the
existing device computes it from the `AccountId` it derived from the verified fetched key (2.7 step E5), never from the
code text. It is the value of steps 1 and 2 and says only that both devices read the same bundle.

**Account number** (spec §3.2 step 3, §3.6.4): the same function applied to the **provisioned account**, not to the
temporary one: the first 10 bytes of the `AccountId` in Crockford base32, 16 characters in 4 groups of 4. The existing
device shows it for its own account. The new device shows it for the `AccountId` of the identity key of the
provisioning's sender, which N5 bound to the seed (2.8.3). The two differ when the new device accepted another account's
provisioning (T12, R6). The step-3 value is never the check code above, which both devices derive from the temporary
account whatever was provisioned, and never the contact safety number of ADR 0012. The SDK names it `account_number`
(`NewDeviceLinking::account_number`, `PendingLinking::account_number`), so no step-3 name says "check code" or "safety
number".

### 2.5 The wire, on `/pigeon/mailbox/1`

Additive messages in package `pigeon.mailbox.v1` (ADR 0012 V10: additive inside the version; a reader that does not
know them refuses them as non-canonical, and the node and the client ship together):

```proto
enum ChallengePurpose {
  // ... values 0 to 3 unchanged ...
  // Subject: the intro queue key of (temporary account, 1). Issued by
  // `ChallengeRequest`, redeemed only by `CloseLinking`.
  CHALLENGE_PURPOSE_LINKING_CLOSE = 4;
}

// The new device publishes its temporary bundle at the node of its code (2.6.1).
message PublishLinkingBundleRequest { bytes bundle = 1; }          // exactly 1 881 bytes
message PublishLinkingBundleResponse {}

// The existing device fetches it by the temporary account of the code (2.6.4).
message FetchLinkingBundleRequest { bytes account_id = 1; }        // exactly 32 bytes
message FetchLinkingBundleResponse { bytes bundle = 1; }           // exactly 1 881 bytes, as published

// The new device withdraws its invitation (2.6.5).
message CloseLinkingRequest {
  bytes account_id = 1;        // the temporary account, exactly 32 bytes
  bytes auth_proof = 2;        // XEdDSA by the temporary device key over pigeon.linking-close.v1, exactly 64 bytes
  bytes challenge_nonce = 3;   // the nonce of a LINKING_CLOSE challenge, exactly 32 bytes
}
message CloseLinkingResponse {}

// One name per blob of a read answer, and the confirm of the temporary queue
// (2.6.8, 2.8.3 "The confirm").
message ReadIntroResponse {
  repeated bytes blobs = 1;    // unchanged: oldest first, at most 64 blobs and 1 MiB
  repeated bytes names = 2;    // one per blob, in the order of blobs: SHA-256 of the blob, exactly 32 bytes
}
message ConfirmLinkingIntroRequest {
  bytes account_id = 1;        // the temporary account, exactly 32 bytes
  repeated bytes names = 2;    // 1 to 64 names, each exactly 32 bytes, strictly ascending
  bytes auth_proof = 3;        // XEdDSA by the temporary device key over pigeon.linking-confirm.v1, exactly 64 bytes
  bytes challenge_nonce = 4;   // the nonce of an INTRO_READ challenge for the temporary queue, exactly 32 bytes
}
message ConfirmLinkingIntroResponse {}

// MailboxRequest.body:  publish_linking_bundle = 8; fetch_linking_bundle = 9; close_linking = 10;
//                       confirm_linking_intro = 11;
// MailboxResponse.body: publish_linking_bundle = 10; fetch_linking_bundle = 11; close_linking = 12;
//                       confirm_linking_intro = 13;
```

- **Caps**, with the `FIELD_OVERHEAD` bound of `crates/proto/src/mailbox_v1/limits.rs` (12 bytes per field and per
  envelope): `PublishLinkingBundleRequest` 1 881 + 2 x 12 = **1 905**; `FetchLinkingBundleRequest` 32 + 2 x 12 = **56**;
  `FetchLinkingBundleResponse` **1 905**; `CloseLinkingRequest` 32 + 64 + 32 + 4 x 12 = **176**; the empty responses fit
  `MAX_SMALL_RESPONSE_BYTES`. PS-594 adds them with compile-time checks; `MAX_REQUEST_BYTES` and `MAX_RESPONSE_BYTES`
  do not change (the `Put` messages stay the largest). `ConfirmLinkingIntroRequest`
  32 + 64 x (32 + 12) + 64 + 32 + 4 x 12 = **2 992**, enforced by the `pigeon-proto` decoder from the first byte of
  the envelope (the `pigeon-net` stream read keeps `MAX_REQUEST_BYTES` for field 11 until it gains a per-field cap;
  the decoder refuses the excess before protobuf reads it). The canonical envelope holds only its body, so its first
  byte is the tag of a body field (1 to 11, wire type 2); the decoder takes the cap of that variant from it for every
  request, and refuses any other first byte before protobuf runs: a one-byte tag of another field (a leading unknown
  field) as not canonical, any other byte as malformed. Protobuf would otherwise skip the leading field and parse a
  confirm of about 131 000 empty names under the overall cap (SL-PS827 item 1). Also before protobuf runs, the body
  must be the one field of the envelope: its length varint is minimal and ends exactly at the end of the request,
  bytes after it are not canonical and a body cut short is malformed, because a protobuf `oneof` keeps the last body
  and a short put followed by a confirm body would pass the cap of a put (SL-PS827 approval item 1);
  `ReadIntroResponse` with its names 1 MiB + 64 x (12 + 32 + 12) + 2 x 12 = **1 052 184** bytes at most, which
  stays within `MAX_RESPONSE_BYTES` (1 MiB + 4 096), checked at compile time; neither overall cap changes.
- **Answers** reuse the existing codes: `INVALID` for a size, structure or key-form failure; `DENIED` for every
  authenticity failure, an unknown or expired temporary account, a refused close and a refused fetch (one answer, as
  elsewhere on this protocol); `QUOTA_EXCEEDED` for the publish rate and the live caps, which concern only the
  requester's own prefix or the node's capacity and tell the new device to pick another node; `TimestampRefusedResponse`
  with the node's time for a `created_at_ms` outside the window, so the new device can sign again with a corrected
  time.
- **Why this protocol and not `/pigeon/directory/0`.** The temporary bundle is not a directory record: it has no
  version floor, is never replicated, lives for minutes and exists only to open the temporary intro queue, which is
  part of the mailbox protocol's intro service (ADR 0021 §2.12 puts intro requests on the mailbox protocol). Putting it
  in the directory would add a record kind with none of the directory's rules.
- **Connection class** (ADR 0021 §2.13): all three requests, the `LINKING_CLOSE` challenge and `ConfirmLinkingIntro` are **class N** (they name an account). The existing device's fetch, `ReserveIntro` and `PutIntro` therefore never share a connection with
  its own-mailbox requests. The new device has no account yet, so nothing it sends is class U.

### 2.6 The node

#### 2.6.1 `PublishLinkingBundle`: order of checks

Cheap before expensive, counters and lookups before any signature, the same order on every node:

1. **Size**: a request above 1 905 bytes is refused while it is read, before decoding (`INVALID`).
2. **Decode** with the canonical re-encoding check; `bundle` exactly 1 881 bytes (`INVALID`).
3. **Structure**: `version` = `0x01`; the type bytes `0x05` of the three curve keys and `0x08` of the Kyber key;
   `registration_id` in `1..=0x3FFC` (`INVALID`).
4. **Time**: `created_at_ms` within `W` = 300 s of the node's clock in either direction (spec §4.5, ADR 0021 Q2);
   otherwise `TimestampRefusedResponse` with the node's time.
5. **Requester**: the connection has an IP source prefix (ADR 0014 §2.7: IPv4 /32, IPv6 /56 by default); a connection
   without one is refused (`DENIED`, fail closed).
6. **Publish rate** of the prefix (value LV2): a token bucket per source prefix; an empty bucket is `QUOTA_EXCEEDED`;
   otherwise one token is **spent here**, whatever the later steps answer, so a stream of bundles with bad signatures
   costs the sender its allowance.
7. **Key forms**: the three curve keys canonical (ADR 0001 §2.9; point decompression) (`INVALID`).
8. **Derive** `account_id = SHA-256("pigeon.account-id.v1" || identity_public_key)` from the key checked in step 7.
9. **Byte-identical retry**: a live bundle for this `account_id` with exactly these 1 881 bytes is answered as applied
   (`PublishLinkingBundleResponse`), and nothing changes: no count, no expiry, no second binding. A retry never
   extends a lifetime. (The bytes equal a bundle that was verified when it was stored.)
10. **Lookups**: a live bundle for this `account_id` with other bytes, or a stored `IdentityDoc` for this `account_id`
    (a real account), is `DENIED`. The second case can only arise if the account's own identity key signed a linking
    bundle, which 2.1 forbids by type; it is refused anyway so that a real account's intro queue is not bound at
    publish time, because `queue_owner` prefers the binding over the custodian. The refusal is publish-time only: if
    the `IdentityDoc` arrives later, the binding keeps answering for the temporary queue key until its expiry
    (at most 180 s, ND4); the custodian wins only for an account that was stored when the bundle was published.
11. **Caps** (read only): the prefix holds fewer than **2** live temporary bundles at this node (ADR 0021 §2.7, user
    decision Q10), the node holds fewer than the global cap of 2.6.6 (value LV7), and the linking reserve has **256 KiB
    free** of stored bytes and of the earmarks of the other live invitations (2.10, R8); otherwise `QUOTA_EXCEEDED`.
12. **Signatures**, all with canonical scalars (`s < L`), under `identity_public_key`: first `bundle_signature` over the
    1 873 bytes rebuilt by 2.3, then `signed_prekey_signature`, then `kyber_prekey_signature`. Any failure is `DENIED`.
13. **Commit under the intro state lock**: steps 9 to 11 are checked again (a concurrent publish of the same account
    or a cap that filled meanwhile), then the bundle is stored (2.6.7), the prefix's live count goes up,
    `earmark_linking_queue(&verified)` holds 256 KiB of the linking reserve for the queue (a refusal takes the entry
    back whole and answers `QUOTA_EXCEEDED`: the reserve filled between step 11 and now), and
    `open_linking_queue(&verified)` binds the queue. The answer is `PublishLinkingBundleResponse`.

A request with several faults gets the first refusal of this order. A peer without the temporary identity key fails at
the first verification (the bundle signature covers the other two); a peer with its own fresh key can force all three.
Either way the refusal is paid for by one token of its own prefix. What a refused publish costs the node is therefore
at most three canonical-key (torsion) checks (step 7) plus three `XEdDSA` verifications (step 12); steps 9 to 11 run
before step 12, so a retry, a refusal by lookup or a refusal by cap costs no signature verification.

#### 2.6.2 The witness `VerifiedLinkingBundle`

`pigeon-crypto` returns a `VerifiedLinkingBundle` only after steps 2, 3, 7, 8 and 12 have passed on the same bytes.
Its constructor is private to the verifying module and its fields are private: the derived `account_id`, the identity
key, the device key, the registration id, the signed prekey and the Kyber prekey (ids, keys and signatures),
`created_at_ms` and the 1 881 bytes. The node uses the account, the device key and the bytes; the existing device also
needs the identity key, the registration id and the prekeys to build the verified linking target (2.8.1), so the same
witness serves both. **`IntroService::open_linking_queue` takes a `&VerifiedLinkingBundle` and nothing else** (no raw
account, device id or key), and the temporary device id is `LINKING_DEVICE_ID` inside it. So the obligation that
PS-582 wrote on the caller becomes a type: no code path can bind a temporary queue without a verified bundle.
`VerifiedLinkingBundle::verify` is **staged**, in the order of 2.6.1: `LinkingBundle::parse` (steps 2 and 3),
`LinkingBundle::check_keys` (steps 7 and 8), which returns a `CanonicalLinkingBundle` that gives the node the derived
`account_id` and is not a witness of anything, and `CanonicalLinkingBundle::verify` (step 12), the only constructor of
the witness. The node calls the stages itself, so it runs steps 9 to 11 (retry, lookups, caps) on the canonical bundle
before it pays for the three signatures of step 12; the existing device calls `VerifiedLinkingBundle::verify`, which
runs the three stages in a row (2.7, E5).

#### 2.6.3 Lifetime and deletion

All times on the **node's** clock, from the moment of step 13 (`received_at`), never from `created_at_ms`:

| Window | From | To | What works |
|---|---|---|---|
| Invitation | `received_at` | `received_at + 120 s` | `FetchLinkingBundle` (spec: "expires after 2 minutes") |
| Delivery grace | `received_at + 120 s` | `received_at + 120 s + grace` (LV1, 60 s) | no fetch; `ReserveIntro`, `PutIntro`, `ReadIntro` and `CloseLinking` still work, so a provisioning that was confirmed and gated late in the invitation can still land and be read |

At the end of the grace, at a `CloseLinking`, or at a node restart, the node deletes in one step the bundle, the
binding of the temporary queue, every blob of that queue (`intro.db` with `secure_delete`) and the prefix's live count,
and gives back every writer's per-prefix share of those blobs (ADR 0021 §2.7). A restart deletes every linking row
(`IntroStore::delete_all_linking`, already in code), because bundles and bindings live in memory only. Expiry is swept
periodically and checked lazily on every linking and intro request, like the intro expiry.

#### 2.6.4 `FetchLinkingBundle`

1. Size (56); decode; `account_id` exactly 32 bytes (`INVALID`).
2. A live bundle for that `account_id` whose invitation window is open: answer its 1 881 bytes unchanged. Otherwise
   `DENIED`.

No other limit than the per-connection request bucket (PS-128): the bundle is public to whoever knows the temporary
`AccountId`, and a fetch changes nothing. The node does not count fetches and does not make them single-use, because a
racing observer could then lock the user's own device out.

#### 2.6.5 `CloseLinking`

The signed bytes, by the **temporary device key** (a device-auth-key domain), node-bound like the intro read proof:

```text
pigeon.linking-close.v1 || u8 len(node_peer_id) || node_peer_id || account_id (32) || nonce (32)
```

Domain `pigeon.linking-close.v1`, 23 ASCII bytes; prefix-free against every registered domain (it differs from
`pigeon.linking-bundle.v1` at byte 15 and from `pigeon.intro-read.v1` at byte 7). `node_peer_id` is the peer id the
authenticated connection proved, never a value from a message.

1. Size (176); decode; exact lengths (`INVALID`).
2. The nonce: a challenge entry with the purpose `LINKING_CLOSE`, the subject `intro_queue_key(account_id, 1)`, the same
   authenticated `PeerId`, not expired; it is consumed (`DENIED` otherwise).
3. A live bundle for `account_id`; the proof verifies under its device key with a canonical scalar (`DENIED`
   otherwise).
4. Delete as in 2.6.3. Answer `CloseLinkingResponse`.

There is no stand-in-key verification for an unknown account: whoever knows a temporary `AccountId` can already learn
whether it is live with a fetch, so equal work would hide nothing. A close is never needed for safety (expiry deletes
everything); it frees the prefix's slot and the reserve early and makes "withdrawn together with the QR" true at the
node. The new device closes after it accepted a provisioning (2.8.3 step N7) and when the user cancels; it does not
close when the QR display ends at 120 s, because a provisioning may still be in flight during the grace. At the end of
the read grace (180 s, the 120 s invitation plus the LV1 grace) the new device sends one best-effort `CloseLinking`:
the node has deleted by then, so `DENIED` counts as done and any other failure is ignored (PS-681 review).

#### 2.6.6 Limits

| Limit | Value | Source |
|---|---|---|
| Live temporary bundles per source prefix per node | 2 | user decision 2026-10-24 (ADR 0021 Q10) |
| Publish rate per source prefix | 10 per hour, burst 5 (LV2) | validated node settings `linking_publish_per_hour` (range 1 to 60) and `linking_publish_burst` (range 1 to 20, at most the hourly value); the ranges follow the ADR 0014 §2.7 pattern and are fixed by the acceptance criteria of PS-616 (values confirmed by the user on 2026-10-25); the flags are `--linking-publish-per-hour` and `--linking-publish-burst` |
| Live temporary bundles per node | `floor(linking_reserve_bytes / 262 144)`: 16 with the default reserve of a 1 GiB quota, 4 at the reserve floor (LV7) | derived, no new knob: the number of 256 KiB provisionings (2.8.1) the reserve can hold. The count follows from the **earmark**: every live invitation holds 256 KiB of the reserve (PS-601, 2.10, R8), so the sum of the earmarks is at most the reserve and an invitation is refused at publish when 256 KiB of the reserve is not free, whatever the count says |
| Blobs and bytes of a temporary queue | the per-queue caps of ADR 0021 §2.7 | unchanged |
| Writers into a temporary queue | the intro limiter, the per-(prefix, queue) sub-cap and the per-prefix share of ADR 0021 §2.7 | unchanged |

The rate buckets and the per-prefix live counts live **in memory only**, keyed by prefix, never written to disk and
never logged, and are dropped at restart (ADR 0014 §2.7, ADR 0021 §2.7). A bucket exists only after it was spent and is
dropped when full again, as in PS-128.

#### 2.6.7 What the node stores

| Item | Where | Kept until |
|---|---|---|
| The bundle bytes, the derived `account_id`, the device key, `received_at` | memory | 2.6.3 |
| The publishing prefix (to release the live count) | memory only, never on disk | 2.6.3 |
| The binding of the temporary queue key to the device key | memory (`IntroService` state, as today) | 2.6.3 |
| The blobs of the temporary queue | `intro.db`, flagged linking, drawing on the linking reserve | 2.6.3; deleted at start |

The node never stores the linking nonce (it never sees it), the seed or any grant in clear. An `AccountId`, a queue key
or a prefix is never written to a log line at info level or above (ADR 0014 §2.10, ADR 0021 §2.1).

#### 2.6.8 `ConfirmLinkingIntro`

The new device deletes blobs of its temporary intro queue that it has processed, so a read capped at 64 blobs or
1 MiB can page past them (2.8.3, "Paging a capped answer"). The confirm is a deletion under the temporary device key,
not an answer to a writer.

**Blob names.** `ReadIntroResponse` names each blob it returns by `SHA-256(blob)`, 32 bytes, in the order of the
blobs. The name is the plain digest, so the new device can recompute it from the bytes it holds. It is not the row id
of the node's store: those ids are one counter over every queue, and their gaps would tell the reader how many intro
blobs others wrote. The name needs no storage and no schema change (it is computed from the stored bytes), is the same
on every read and after a restart, and tells the reader nothing it does not already hold. Two identical blobs of one
queue share a name, and a confirm of that name deletes both; the reader processed that content either way.

**The signed bytes**, by the **temporary device key** (a device-auth-key domain), node-bound like the close proof:

```text
pigeon.linking-confirm.v1 || u8 len(node_peer_id) || node_peer_id || queue_key (32) || nonce (32) || u8 n || name_1 (32) || ... || name_n (32)
```

Domain `pigeon.linking-confirm.v1`, 25 ASCII bytes; prefix-free against every registered domain (it differs from
`pigeon.linking-close.v1` at byte 16 and from `pigeon.intro-read.v1` at byte 7, counting from 0). `queue_key` is
`intro_queue_key(account_id, 1)`, the subject of the challenge. `node_peer_id` is the peer id the authenticated
connection proved, never a value from a message. `1 <= n <= 64` (`MAX_GET_BLOBS`) and the names are in strictly
ascending byte order, so one set of names has one encoding and no name appears twice; the request carries the names
in that order, and a request that breaks it is refused at decode. The bytes are built by
`pigeon_proto::mailbox_v1::linking_confirm_signed_bytes` and are never parsed back.

1. Size (2 992, from the first byte); decode; exact lengths; 1 to 64 names, strictly ascending (`INVALID`).
2. Expired invitations are closed first (2.6.3), so a confirm after the end of the grace finds no binding even before
   the periodic sweep.
3. The nonce: a challenge entry with the purpose `INTRO_READ` (ADR 0021 §2.4: the intro confirm redeems the intro
   read purpose), the subject `queue_key`, the same authenticated `PeerId`, not expired; it is consumed whatever the
   rest answers (`DENIED` otherwise). A replayed confirm finds its nonce spent.
4. The owner, under the state lock: the temporary device key the queue is bound to. A device's own intro queue has no
   linking binding and is never confirmed here.
5. The proof, verified with the lock released, against the owner, or against the service's stand-in key when there is
   no binding, so a closed, expired or foreign queue costs the same signature check as a bound queue with a bad proof
   (SL-PS584 F3); a canonical scalar is required (`DENIED` otherwise).
6. The owner again under the lock (the invitation may have closed during the verify; `DENIED`), then the oldest window
   of the queue that `ReadIntro` would answer (64 blobs, 1 MiB). The names of that window are hashed with the lock
   released; the owner is checked a third time under the lock, and the blobs of the window whose name the request
   lists are deleted and their writers' shares released (ADR 0021 §2.7). Answer `ConfirmLinkingIntroResponse`,
   whatever the number deleted.

**Why the window is enough.** A device names only blobs a read returned, and a read returns the oldest blobs up to the
caps. Later writes come after them, and deletes only remove blobs, so every named blob still stored is inside the
oldest window: the confirm never reads or hashes more than a read returns. A name outside the window (deleted,
expired, never served) deletes nothing and is not an error, so the answer does not count.

**What it stores.** Nothing: a confirm deletes rows and releases shares, and a refused confirm deletes nothing. The
only state it changes besides the deletion is the spent challenge.

### 2.7 The existing device: fetch, authentication and refusals

In this order, before anything is shown as "ready to send":

- **E1. Parse** the code (2.4). A refusal stops the flow with the generic message.
- **E2. Dial** the node of the code. The transport's authenticated `PeerId` must equal the final `/p2p` peer id of
  the code; otherwise stop ("could not reach the node of this code"). This stops a network attacker from answering in
  the node's place. The address in the code is a hint: a device that cannot use its transport (a browser needs
  WebRTC-direct, ADR 0005; a native client dials QUIC) may dial any other address it learns for the same peer id in
  the same network (2.14), under the same `PeerId` check. The connection is class N with a fresh `PeerId` (ADR 0021
  §2.13).
- **E3. Fetch** the bundle by `temporary_account_id`. `DENIED` means "the code has expired or is unknown".
- **E4. Fingerprint.** The response is exactly 1 881 bytes and `SHA-256("pigeon.linking-fingerprint.v1" || bytes)`
  equals the code's fingerprint; otherwise stop ("the node did not return the bundle of this code"). A wrong or
  malicious node can only return the genuine bytes or fail here.
- **E5. Verify** with `VerifiedLinkingBundle::verify` (structure, key forms, the three signatures) and compare the
  **derived** `AccountId` with the code's `temporary_account_id`; otherwise stop. This is the spec's rule: the
  `AccountId` in the code must be the hash of the key of the bundle that was fetched and checked.
- **E6. Age** on the device's own clock: refuse when `created_at_ms` is more than `W` (300 s) in the future or older
  than `120 s + grace + W`. The node's invitation window is the real bound; this check covers a node that serves a
  stale bundle.
- **E7. Single use on the sender side**: the device refuses a temporary `AccountId` that it already provisioned, kept in
  memory for `120 s + grace + W`.
- **E7a. The linking can finish** (ADR 0026 §4.3). At least one network of the account's `IdentityDoc` must be one
  where this device holds its own write grant and that is the public network or is listed with at least one address in
  the trailer of 2.8.2; otherwise stop before E8, with the message of ADR 0026 §4.3. No seed is sent for a linking
  that cannot finish.
- **E8. Ask.** The check code is computed from the `AccountId` derived in E5; the device asks "Send your account to
  this device?", shows the check code, and requires the user to confirm that the new device shows the same code
  (required on the paste path, shown on the QR path, spec §3.2); then the password or user-presence gate in the
  core/SDK operation.
- **E9. Send** (2.8.1): a session to (temporary `AccountId`, device 1, temporary device key) built from the verified
  bundle, then `ReserveIntro(temporary_account_id, 1)` and `PutIntro` at the node of E2, on a class N connection.

How each substitution is caught:

| What an attacker changed | Caught at | Result |
|---|---|---|
| Only `node_address` (its own node, or another honest one) | E2 if the peer id was kept; E4 if the node serves other bytes; nothing if it serves the genuine public bundle | The provisioning is encrypted to the temporary identity, so a wrong node can only drop it (linking fails) or pass it on; it learns the existing device's address (T8) |
| Only `fingerprint` | E4 | refused |
| `fingerprint` and the bundle at the node (a bundle of its own temporary identity) | E5 (its key hashes to another `AccountId`) | refused |
| `temporary_account_id`, `fingerprint` and node together (a complete code of its own) | E8: the check code differs in 80 bits from the one the new device shows | the user refuses; matching 80 bits of a fresh SHA-256 output takes about 2^80 work per invitation, inside 2 minutes |
| The bundle bytes in transit | E2 (authenticated, encrypted channel), then E4 | refused |

### 2.8 Provisioning

#### 2.8.1 The message

- The provisioning is a **session-starting message of ADR 0011 §2.6**: a libsignal `PreKeySignalMessage` (PQXDH) to the
  temporary identity, from a session built from the verified bundle **without a one-time prekey**, whose padded
  plaintext holds the first-message frame (version 1, the CB1 binding, the sender's `IdentityDoc` and `DeviceList`)
  with the provisioning payload (2.8.2) as the frame's payload. The CB1 binding names the existing device as initiator
  and (temporary `AccountId`, 1, temporary device key) as responder. Nothing new is parsed by the new device except the
  payload, and it receives the sender's verified records with it.
- **The verified linking target (amends ADR 0011 §2.6).** CB1 rule I1 binds only a session started from a verified
  remote device, which otherwise comes from a verified `DeviceList`. The temporary device has none, and before this
  ADR the provisioning was exempted from CB1 instead (no frame, no session record, no send). This ADR replaces that
  exemption: the target is a **verified linking target** that `pigeon-crypto` builds only from the
  `VerifiedLinkingBundle` of step E5 (temporary `AccountId`, device id 1, temporary device key, registration id, both
  prekeys; libsignal address `device_address(temporary AccountId, temporary device key)`, device 1). No other path may
  build a target without a `DeviceList`. The amended ADR 0011 §2.6 bullet is the rule; in short:
  - **Existing device (initiator):** I1 to I4 with the verified linking target; the state is send-ready (`0x02`,
    started here from a verified bundle); it sends exactly one message on it (the provisioning) and accepts exactly one
    `SignalMessage` from it (the step-3 reply, 2.8.4), never a `PreKeySignalMessage`; the record is held in memory
    only, inside the pending-linking state of 2.8.4, never in the session store, and deleted when the linking ends.
  - **New device (responder):** decrypt-then-bind with the temporary identity, device key and prekeys as receiver; the
    bound state is `0x01`; before its one send of the confirmed reply (kind `0x01`, the step-3 reply that carries the
    permanent device key and the grants) it runs R3 (a `DeviceList` fetch of the account it learned from the seed) and
    sends only if the initiator key is still the active holder. The refused reply (kind `0x02`, 2.8.4) carries no key
    and no grant, so it runs no R3 and fetches no `DeviceList`: it is sealed against the `DeviceList` the provisioning
    carried (N2), in which the initiator is active, so a refusal never depends on the network; memory only; wiped with
    the other temporary values.
- **No one-time prekey**: libsignal accepts a bundle without one (ADR 0014 §2.6). Without it a first message can be
  replayed, but the new device accepts at most one provisioning (2.8.3), and the signed prekey lives only for the
  minutes of the invitation, so the forward-secrecy argument for a one-time key does not apply.
- **Padding: always the 256 KiB bucket** (value LV8). The padded plaintext is exactly the largest padded size
  (`PADDED_PLAINTEXT_BYTES[3]`, 258 048 bytes); with a floor equal to the largest size, the canonical-padding rule of
  `crates/core/src/padding.rs` (the smallest size above the floor) yields exactly that size, so the encoding stays
  unique. Why: a smaller bucket would tell the node a coarse grant count, which is a coarse contact count of the
  account; the linking reserve is already sized in 256 KiB provisioning blobs (ADR 0021 §2.7, PS-579), and more grants
  fit in the one message. **This is a named exception to the user's rule PS-477 Q2** (ADR 0011 §2.6: a first-message
  frame goes in the smallest bucket that holds it, never below 16 KiB), **confirmed by the user on 2026-10-25** (LV8);
  Q2 still governs every other first message.
- **New production code on the receiving side.** `unpad_session_start` (floor 16 KiB, smallest size above it) refuses
  a 258 048-byte plaintext whose payload would fit a smaller bucket (`NonMinimalSize`). The new device therefore needs
  an unpad with the floor equal to the largest size, used only for the provisioning (requirement on PS-024, with its
  own refusal tests: any other size is refused).
- **Secret exit (ADR 0001 [A1], ADR 0021 §2.5).** The whole padded plaintext (padding header, frame, payload with the
  seed and the private write keys, zero padding) is written into one `SecretPayload` of 258 048 bytes, whose only exits
  encrypt (`seal_first_message` on the pending CB1 binding). The seed enters it through a `pigeon-crypto` function that
  writes into the payload (the provisioning exit of ADR 0001 §2.5); the grants through `WriteGrant::append_to` and `ReceivedWriteGrant::append_to` (ADR 0021 §2.5). The
  existing padding functions (`padding::pad_session_start`, `padding::pad_ratchet`) and frame functions that return a
  `Vec<u8>` are **not** used for this message (requirement on
  PS-024/PS-594).
- It travels with `ReserveIntro` and `PutIntro` into the temporary queue (ADR 0021 §2.7 step 2), on the node of the
  code, under the intro limiter, drawing on the linking reserve.
- It is the grant carrier between own devices that ADR 0021 §2.5 names ("linking provisioning"). The send rule of ADR
  0021 §2.5 holds as written: the existing device's temporary state is `0x02` (started from a verified bundle), and its
  recipient is the temporary identity that E4, E5 and E8 authenticated and the user approved behind the gate.

#### 2.8.2 Payload layout

The frame's payload field, version 2 (`provisioning_version` `0x02`, ADR 0026 §4.2 "Version"), every integer big-endian:

| Offset | Bytes | Field | Rule |
|---|---|---|---|
| 0 | 1 | `provisioning_version` | `0x02` (the layout with the trailer below, ADR 0026 §4.2 "Version"); any other value, `0x01` included, is refused |
| 1 | 64 | `seed` | the 64 canonical ASCII bytes (ADR 0001 §2.1); read with `Seed::from_provisioning(&payload[1..65])` straight from the `Zeroizing` plaintext, no `String`, no `Vec`, no protobuf |
| 65 | 16 | `linking_nonce` | the nonce of the code |
| 81 | 4 | `total_grant_count` | every grant the existing device holds at sending time, this message's included |
| 85 | 2 | `grant_count` | entries in this message, at most `total_grant_count` |
| 87 | ... | `grant_count` entries | below |

Each entry:

| Bytes | Field | Rule |
|---|---|---|
| 32 | `sender_account_id` | the account part of the sender's device address (ADR 0011 §2.6, S2) |
| 32 | `sender_device_key_hash` | `SHA-256("pigeon.device-address.v1" \|\| sender device key)`, the device part of that address |
| 75 to 329 | `grant` | the write-grant record of ADR 0021 §2.5 (`u8 version \|\| u8 len(network_id) \|\| network_id \|\| mailbox_id (32) \|\| write_private_key (32) \|\| u64 registration_version`), read with `WriteGrant::parse_prefix` |

After the last entry comes the **trailer of client-endpoint hints** (ADR 0026 §4.2): `hint_network_count (1) ||
[network_id_length (1) || network_id || address_count (1) || [address_length (1) || address] x address_count] x
hint_network_count`. The payload is exactly `87 + sum of entry lengths + trailer length` bytes. The trailer is planned
before the grants.

- **One encoding**: the payload is exactly `87 + sum of entry lengths + trailer length` bytes (ADR 0026 §4.2) (no
  trailing byte; the zero run belongs to the padding layer), and the entries are in strictly ascending byte order of
  `sender_account_id || sender_device_key_hash || network_id`, which also forbids two grants for one (sender,
  network).
- The existing device's **own** write grants (one per network: its own mailbox) are entries whose sender is itself; the
  others are the received grants of the account (ADR 0021 §2.5 "Received grants are account-wide"). The new device
  stores each under the store rules of ADR 0021 §2.5, under the record name `grant.v1.<sender device address>.<network
  id>`.
- **Room**: 258 048 − 5 (padding header) − 73 (frame) − the two records − 87. With an `IdentityDoc` of about 2.1 KB
  and a `DeviceList` of a few devices, about 255 000 bytes remain: about 650 entries at the longest network id (393
  bytes) and about 1 500 at a 32-byte network id (170 bytes), in line with ADR 0021 §2.5 ("about 700"). The entries
  that do not fit follow after linking step 4, as own-device messages into the new device's intro queue, in the
  overflow batches of 2.8.6; `total_grant_count > grant_count` tells the new device to expect them. The trailer of
  client-endpoint hints (ADR 0026 §4.2) is planned first and comes out of this room: at the worst case about 172 000
  bytes remain for grants (about 440 entries at the longest network id), and at the typical case the room shrinks by
  under 1 % (ADR 0026 §4.2, "Room"); the figures above are the room before the trailer.
- **Which entries the message takes (2.8.6).** The existing device's own grants (the entries whose sender
  is itself, at most one per network) are always in the message, because the new device needs one of them to send the
  step-3 reply (2.8.4). The remaining room takes the longest prefix of the other grants in the canonical order, and
  the message's entries are written in the canonical order above, so the layout and its reader do not change. The own
  grants always fit: an `IdentityDoc` lists at most 64 networks (ADR 0011 §2.6, "Caps"), so they take at most 64 x 393
  = 25 152 bytes, and with both records at their caps (the frame without its payload is then about 65.7 KiB, ADR 0011
  §2.6, "Size") about 190 000 bytes of room remain, which the entries and the trailer share. The trailer takes at most
  82 497 bytes (ADR 0026 §4.2, "Size") and is written first ("Room" above), and the own grants and that largest
  trailer together stay inside the 190 000 bytes, so the own grants still always fit.
- **Only the networks of the `IdentityDoc` (2.8.6).** The plan, and so the provisioning, its
  `total_grant_count` and the overflow, carries only grants whose network the `IdentityDoc` in the frame lists. The
  new device refuses a grant for any other network (2.8.3, the receiving-account check of N2), and the store has no
  delete in v1 (ADR 0021 §2.5), so the existing device can still hold grants for a network the account has left; they
  stay out. The bound of 64 own grants above holds only with this rule. Requirement on the SDK (card PS-723, 2.13).
- There is no history key (derived from the seed), no device id for the new device (the existing device chooses it
  when it signs `DeviceList` v+1, step 4) and no address of the existing device (it is in the CB1 binding and the
  records of the frame).

#### 2.8.3 The new device, from publication to acceptance

- **N0. Publish first.** The new device shows the QR or the text code only after `PublishLinkingBundle` succeeded, so
  every code it shows names a bundle that the node holds. A refusal (`QUOTA_EXCEEDED`, a private-network gate, a
  timestamp refusal after one corrected retry) makes it try another node (2.14) before anything is shown.
- **Reading.** It reads its temporary queue with `ReadIntro` (purpose "intro read", proof by the temporary device key)
  until the end of the grace, polling while the code is shown. A `DENIED` answer to `ReadIntro` or to its challenge
  while the invitation should be live means the node lost the binding (a node restart deletes every linking row,
  2.6.3): the device wipes the invitation and starts a new one with new values, and says so.

For each blob read, in this order:

- **N1.** libsignal decrypts it as a `PreKeySignalMessage` to the temporary identity with the temporary prekeys, on
  copies (decrypt-then-bind, ADR 0011 §2.6).
- **N2.** The plaintext is exactly the 256 KiB padded size and unpads canonically (2.8.1); the frame parses; the
  sender's `IdentityDoc` verifies and its `AccountId` is the hash of the message's identity key; its `DeviceList`
  verifies and lists the sender device key as the active holder of the sender device id; CB1 verifies with the
  responder fields (temporary `AccountId`, 1, temporary device key).
- **N3.** The payload parses strictly (2.8.2): version `0x02` (any other value refused, ADR 0026 §4.2 "Version"),
  exact length, counts, entry order, every grant record and the trailer of ADR 0026 §4.2 (counts of at most the
  networks of the frame's `IdentityDoc` other than the public network, order, each network in the `IdentityDoc` and
  not the public network id (a byte value that spec §4.2 must still define, card PS-605, before PS-608 is Ready), each
  address under ADR 0010 §2.3.1).
- **N4.** `linking_nonce` equals the nonce of this invitation (compared in constant time). This is what a node or any
  other party that did not see the code cannot produce: the temporary bundle is public at the node, so without the
  nonce the node itself could provision the new device with an account of its own.
- **N5.** `Seed::from_provisioning` accepts the seed, and the public key of `Seed::identity()` equals the identity key
  of the `PreKeySignalMessage` (which libsignal authenticated in PQXDH), so the seed is the seed of the account that
  sent it.

Then, over the blobs:

- **N6. At most one account, decided over everything read.** The device accepts a provisioning only at the end of a
  read round in which it processed **every** blob the queue returned, and only after an answer that is not full (a
  full answer is defined in the next bullet and is followed by further reads), and only if, over **every** blob read
  since the
  invitation began, the blobs that passed N1 to N5 name exactly one `AccountId`. Two or more accounts: everything
  received is refused and wiped, the device tells the user that another device answered this code, and a new
  invitation is needed. Several blobs of the one account (a replay or a retry) count as one; the first is used. Blobs
  that fail N1 to N5 do not count and are dropped without an answer; nothing of them is shown, stored or logged.
- **Paging a capped answer.** `ReadIntro` ends an answer at `MAX_GET_BLOBS` (64) blobs or at
  `MAX_GET_RESPONSE_BLOB_BYTES` (1 MiB) of blob bytes, whichever comes first, oldest first, and `ReadIntroResponse`
  carries the blob bytes only, with no "more" flag. A read does not remove the blobs, so a capped answer would repeat
  the same oldest blobs and a provisioning behind them would stay unread for the whole invitation.
  - **Full answer.** An answer is full when its blob count is `MAX_GET_BLOBS`, or when its blob bytes are more than
    `MAX_GET_RESPONSE_BLOB_BYTES - MAX_BLOB_BYTES` (768 KiB). The second test is exact for a truncation: the node
    stops at the byte cap only when the next blob does not fit, that blob is at most `MAX_BLOB_BYTES` (256 KiB), so
    a byte-truncated answer always holds more than 768 KiB; an answer of 768 KiB or less cannot have left a blob out
    for the byte cap. An untruncated answer above 768 KiB is also called full and costs one more read. A count-only
    rule has an escape: at a quota above 1 GiB the per-queue cap is above 1 MiB (R2), and an observer who writes its
    own valid provisioning and then 3 blobs of 256 KiB (from one prefix this needs a quota of 4 GiB or more, because a
    prefix holds a quarter of a queue, PS-820; from several prefixes, above 1 GiB) gets a 4-blob answer of exactly 1 MiB that a count-only rule
    calls not full; N6 would accept the observer's account, N7 would close the invitation and delete the user's
    provisioning behind it unread, and only the account-number comparison of step 3 would catch it (R6).
  - **Accept and page.** N6 accepts only after an answer that is not full. After a full answer the device confirms
    the blobs it processed and reads again, and paging stops at the end of the read grace (180 s, 2.6.5), so no
    paging outlives the invitation.
  - **The confirm.** The device confirms every blob it has processed in the round, the blobs dropped at N1 to N5
    included, after judging them. The confirm is a read-side deletion under the temporary device key, not an answer
    to the writer and not an acceptance: a blob that passed N1 to N5 is kept in memory as the N6 candidate (or wiped
    with the rest when a second account appears), and a blob that failed N1 to N5 stays out of the one-account
    decision exactly as above. Confirming the processed blobs also releases the writers' share of the intro budget
    (ADR 0021 §2.7), so the caps cannot pin the reader to the first page.
  - **The confirm on the wire.** `ReadIntroResponse` names each blob by `SHA-256(blob)`, and
    `ConfirmLinkingIntro` deletes named blobs of the temporary queue under a proof by the temporary device key over
    the domain `pigeon.linking-confirm.v1` (node peer id, queue key, the nonce of an intro read challenge, 1 to
    `MAX_GET_BLOBS` names in strictly ascending order), checked in constant work as for `ReadIntro` (SL-PS584 F3):
    wire, limits and order of checks in 2.5 and 2.6.8. PS-162 still covers the intro queues of account devices.
    **PS-828** (SDK) judges, then confirms what it judged, dedupes by name instead of a positional skip, pages by
    both caps with the full-answer rule above, and pins the R2 bound with a test; it needs the temporary bundle to
    sign the confirm, as it signs the read and the close proofs (2.1). The reader (`crates/sdk/src/linking/`) names
    every blob itself, `SHA-256` of the bytes it holds, and never uses a name the node sent: the adapter drops the
    names of a `ReadIntroResponse`, so a node cannot make the reader skip, deduplicate or confirm a blob by lying about
    a name. A blob whose name was handed to the checks is not handed out again, and a blob that comes back (a confirm
    that failed) is confirmed again, not judged again. The reader confirms after judging, only while the invitation
    stays open (an accepted or refused round closes it), and nothing after a cancel or a failed read; a failed confirm
    leaves what was judged, so the next round confirms the same names. One read per round, paced by the caller's
    poll interval, so a node that always answers full cannot make the reader flood it.
  - **Queue-full residual.** A flood that fills the queue before the provisioning is stored makes the existing
    device's `PutIntro` fail; that is availability only and is a residual the user signed on 2026-11-07 (R2, with the cost
    figures after the per-prefix sub-cap of PS-820: one ticket from the existing device's own prefix, in the same
    queue or, through the node-wide share, in any other queue; 4 prefixes from another; R8 for the reserve case). No junk blob ever ends the invitation or enters the one-account decision.
  - **The existing device retries a put refused as full (PS-828).** The user decided on 2026-10-31 (R2 option B) that
    this retry exists; the producer decided the values below on 2026-10-31 (proposed by PS-828 from D6 and E6; protocol
    timing, so a named constant `PUT_RETRY_INTERVAL` and not an operator setting). E9 repeats
    a `PutIntro` that the node answers `QUOTA_EXCEEDED` with the same sealed bytes (the blob is sealed once) and a
    new ticket from `ReserveIntro`, every two fetch intervals (20 seconds, `PUT_RETRY_INTERVAL`, the pacing of D6 for
    the same reason: the new device reads every fetch interval and confirms what it judged), for as long as the
    next attempt still falls before the end of the delivery grace of the invitation (180 seconds after the bundle was
    made, the bound E6 already derives), and for at most `MAX_PUT_ATTEMPTS` puts, the invitation lifetime plus the
    grace over the wait (`(120 + 60) / 20`, nine). The count is enforced and not implied by the deadline: the deadline
    counts from `created_at` of the bundle, which the new device chooses within the E6 window (up to 300 seconds
    ahead), and from a clock that can step back, so the deadline alone could stretch the attempts. Nine is an upper
    bound: at the default limiter (a burst of 5 per prefix and target, 10 an hour) about 5 puts happen before
    `ReserveIntro` is refused. The device asks the profile for the removed-state refusal (ADR 0027 section 2.4) before
    the loop and again after every wait, before it reserves a new ticket, so a device removed while the retry waits
    sends and reserves nothing more. Any other
    refusal, a refused `ReserveIntro` (the limiter, a closed invitation) and a transport error end the retry at
    once with that error. The temporary account stays recorded as provisioned (E7) from the first ticket on. The
    retry raises the observer's cost from filling the queue once to refilling it after every confirm, inside the
    ticket limits of ADR 0021 §2.7; it does not close the residual.
- **N7.** The device closes the invitation (2.6.5), so no later blob can arrive.
- **N8.** Before activation, the ADR 0022 §2.6 "Restore/link" rule: refuse to activate a sealed account. Then step 3
  and the reply of 2.8.4. At step 3 the new device shows the **account number** (2.4) of the accepted provisioning,
  `CheckCode::of` the `AccountId` of the provisioning's sender (the account N5 bound to the seed), and never reads the
  temporary identity for it; it shows it only from the acceptance until the reply is sent or the linking ends, and the
  user compares it with the account number on the existing device. Tests:
  `the_new_device_shows_the_account_number_of_the_accepted_provisioning`,
  `the_new_device_account_number_is_not_the_step_two_check_code`,
  `the_new_device_shows_no_account_number_before_the_acceptance`,
  `the_new_device_shows_no_account_number_once_the_linking_is_over`,
  `two_accounts_give_account_numbers_that_do_not_match` (`new_device/tests/safety_number.rs`) and, on real nodes,
  `the_new_device_shows_no_account_number_once_the_reply_is_sent` (`tests/it/linking_new_device/observer.rs`).
- **N9.** Reach the account's networks through the trailer, keeping up to two distinct nodes per network (class N to
  the first, class U to the second; one node only when only one is reachable), and send the reply on a reached network
  (ADR 0026 §4.4).

**Which ADR 0021 §2.5 accept checks apply to the carried grants.** The grants arrive inside a provisioning that passed
N1 to N6, which is the "linking checks" carrier of ADR 0021 §2.5, not a correspondent's session, so:

| ADR 0021 §2.5 check | At provisioning | Why |
|---|---|---|
| Strict, canonical grant record | yes (N3, `WriteGrant::parse_prefix`) | |
| Carried by an own device | yes: the provisioning itself (N2, N5) | the linking checks are the authority ADR 0021 §2.5 names |
| Network in the **receiving** account's networks | yes: the network is listed in the account's `IdentityDoc` of the frame (N2) | the new device's account is that account |
| Network in the **sender's** verified `IdentityDoc` | **deferred**: the original sender's `IdentityDoc` is not on hand. The existing device ran this check when it first accepted the grant; the new device runs it again before its first write with that grant, when it fetches the sender's records to open a session anyway, and drops the grant if it fails | the provisioning carries no correspondent records |
| Store rules 1 to 5 | yes, under the record name `grant.v1.<sender device address>.<network id>`; the canonical order (2.8.2) makes a duplicate (sender, network) impossible | a new device holds no grant yet, so rule 1 (store) applies to each |
| Grants whose sender is the existing device itself | yes, as above; the sender's `IdentityDoc` is the account's own, so the deferred check is already met | |

Nothing is written to the store before activation (N8, the confirmation of step 3 and the verified listing of 2.8.5):
until then the grants stay in the `Zeroizing` plaintext, and a refusal at step 3 wipes them with the rest.

#### 2.8.4 Step 3: the reply on the provisioning session, and step 4

The new device must give the existing device its **permanent** device authentication key, which the existing device
then lists in `DeviceList` v+1, and the grants of its own new mailboxes (ADR 0021 §2.5: "whose grant the new device's
linking answer (step 3) carries"). The key that enters `DeviceList` v+1 gets full device authority, so this channel
is authenticated to the device whose check code the user confirmed, and to nothing else.

**The pending-linking state (existing device).** Created at E9 when the provisioning is sent. It holds, in memory
only: the temporary session record (2.8.1), the temporary `AccountId` and identity key, the send time and whether the
local user has confirmed the account number (2.4). At most one exists per device; a second linking while one is pending is
refused ("finish or cancel the linking in progress"). It ends, and is wiped, at the first of: a reply applied (A9), a
reply of kind "refused" or one that fails A3, A7 or A8, the local user's "the numbers differ" or cancel, the timeout
of **10 minutes** after the provisioning was sent (value LV10), or a restart of the app.

**The reply** (new device to existing device): the plaintext of **one `SignalMessage` on the temporary session**,
padded by the plain ratchet rule (padding version 2, ADR 0011 §2.6: the header that `padding::ratchet_header` writes,
with its 11 fresh bytes, and the smallest bucket that holds it), built in a `SecretPayload` because it may carry
private write keys. Version 1, every integer big-endian:

| Offset | Bytes | Field | Rule |
|---|---|---|---|
| 0 | 1 | `reply_version` | `0x01` |
| 1 | 1 | `kind` | closed list: `0x01` confirmed, `0x02` refused |
| 2 | 33 | `permanent_device_auth_public_key` | kind `0x01` only; canonical (ADR 0001 §2.9); not the temporary device key |
| 35 | 1 | `grant_count` | kind `0x01` only; 0 to the number of networks of the account's verified `IdentityDoc` |
| 36 | ... | `grants` | kind `0x01` only; write-grant records (ADR 0021 §2.5) of the new device's own mailboxes, at most one per network, strictly ascending by `network_id` |

A reply of kind `0x02` is exactly 2 bytes; one of kind `0x01` is exactly `36 + sum of grant lengths`. No trailing
byte.

**When the new device sends it.** Kind `0x01` only after the user confirmed the account number (2.4) on the new device (spec
§3.2 step 3) and after the new device made its profile (root key hedged with the seed, ADR 0013 row 3), drew its
permanent device key (ADR 0013 row 9, hedged with the new `HK`), registered its mailboxes (ADR 0021 §2.3, class U) and
passed R3 on the temporary session (2.8.1). Kind `0x02` when the user says the account numbers differ; the new device
then wipes everything it received (spec §3.2 step 3). It sends the reply once, by `Put` into the existing device's
mailbox of a network that the new device reached (ADR 0026 §4.4, N9), with the grant whose sender is the existing device
for that network (provisioned, 2.8.2; ADR 0021 §2.7 step 3), and then wipes the temporary session and every temporary
value.

**The value of step 3 on each side.** The new device shows the account number of the provisioning it accepted
(`NewDeviceLinking::account_number`, 2.4, N8). The existing device shows the account number of its own account
(`PendingLinking::account_number`), only while its linking is pending (`ExistingDevice::pending` returns none before the
send, after the timeout of LV10 and after a cancel, so there is no number to show then). Neither reads the temporary
identity. With the user's own provisioning the two are equal. An observer who has the nonce and provisions its own
account alone passes N1 to N6 (T12), and then the new device shows the observer's account number:
`an_observer_with_the_nonce_alone_is_accepted_and_the_new_device_shows_its_account_number`. What the user sees then
depends on the race (R6), and the text states both cases:

- **The honest node, an observer first.** The observer's blob is in the queue when the new device decides, and N7 closes
  the invitation. The user's own send then fails with a transport error (the invitation is closed), so the user's device
  has no pending linking and shows no number, while the new device shows the observer's number:
  `after_an_observer_was_accepted_the_users_send_is_refused_and_leaves_no_pending_linking`.
- **The user's provisioning lands after the decision** (a provisioning put between the read and the close of N7, or a
  node of the code that accepts a put and does not store it for this reader). The user's device shows its own account
  number and the new device shows the observer's, so the numbers differ and the comparison fails:
  `when_the_users_provisioning_lands_after_the_decision_the_two_account_numbers_differ`. The user then says the numbers
  differ and nothing is activated:
  `numbers_differ_after_an_observer_provisioning_sends_only_the_refusal_and_wipes`,
  `after_the_numbers_differ_neither_account_lists_a_new_device`.

The F06 end-to-end test (`tests/f06_link_device.rs`) drives the equal case: the two account numbers are equal on both
devices and both differ from the step-2 check code. A comparison of two numbers is still a human step: a screen that
shows only part of the 16 characters leaves room to grind the rest (80 bits). The linking screen must therefore require
the comparison of all four groups; that is a requirement on the screen design card (design-before-code), not a rule in
force, because M1 has no CLI or client linking screen.

**Which node the reply of kind `0x02` goes to, and what is dialled before the user confirmed.** The refusal runs before
the user confirmed anything and before N9 has reached any network, so no address from the unconfirmed provisioning is
used for it: the caller names the one reply node (for kind `0x02`, a node it already knows, never an address read from
the provisioning, which an observer chose). Before the user confirmed the account number, the new device's only
outbound request after the acceptance (N7 done) is that one `Put` of the reply of kind `0x02` (the two plaintext bytes
`01 02`, padded and sealed on the provisioning session) to that node, and it dials no node of its own, fetches no
`DeviceList` and reads no directory (security-lead pick, the safest option, recorded under PS-972; the requests of the
invitation itself, at the node of the code, come before the acceptance):
`numbers_differ_after_an_observer_provisioning_sends_only_the_refusal_and_wipes` pins the dial set to exactly the reply
node. The N9 trailer of ADR 0026 is not built yet, so a test that no trailer address is dialled before the confirmation
belongs to the card that builds it.

**Acceptance on the existing device**, in order:

- **A1. Only while linking is pending.** A blob whose clear envelope header names the pending temporary identity key
  and device 1 goes to the linking handler; nothing else does, and the linking handler is never reached from any other
  session. A blob that the linking handler takes never reaches the normal handler, also when the linking handler drops
  it at A2 (a `PreKeySignalMessage`, a blob that does not decrypt, a second message): the normal handler could
  otherwise start a session with the temporary identity. Every reader of the own mailbox asks the linking state first.
  **Without a pending state** (none was created, or it ended at any of the ends listed above, the LV10 timeout and a
  restart included) no blob is the linking handler's: a blob that names a temporary identity, also one that this device
  provisioned a moment ago, goes to the normal handler like any other blob. The single-use memory of E7 is not asked
  here: it only refuses a second provisioning to the same temporary `AccountId`, and a restart clears it as well, so it
  could not cover the restart case. The normal handler gives such a blob nothing:
  - a `SignalMessage` (the step-3 reply) needs a session with its sender, and the temporary record never entered the
    session store (2.8.1); the sender is no contact, so the blob does not open and is skipped (logged without its
    content);
  - a `PreKeySignalMessage` is a session start from an unknown account and gets exactly the rules of any such sender
    (ADR 0011 §2.6): it can never reach the linking handler, take a device id, enter a `DeviceList` or store a grant
    under the own account.

  The ADR 0011 §2.6 rule that the existing device "never accepts a `PreKeySignalMessage` for that address" covers the
  pending-linking temporary record, and the normal inbox while the linking is pending; once the pending state ended,
  the temporary address is an ordinary unknown sender under that section's rules.

  The residual is availability only (R18): a reply that arrives after the pending state ended is lost, the existing
  device lists no key, and the new device wipes at its deadline (2.8.5) and the user links again. It gives no authority:
  the blob is treated as one from any unknown account, which anyone can make with a fresh key. Where this device
  provisioned that temporary identity and the provisioning reached it, the holder of its private key also holds the
  seed, so the normal path gives it nothing it does not already hold.
- **A2. Only a `SignalMessage` that decrypts on the pending temporary state.** A `PreKeySignalMessage` for that address
  is refused (it never creates a state). The message is opened on a copy of the temporary record. A correspondent that
  holds a write grant to this mailbox can store any blob with any header, but it cannot make a message that decrypts
  on this state: its keys come from the PQXDH between this device's base key and the temporary prekeys, which only
  this device and the holder of the temporary identity know. A blob that fails here is dropped and the wait goes on.
- **A3. Strict parse** after the canonical unpad: the layout above. A message that decrypts on the state and fails
  here ends the linking (only the temporary identity's holder could have sent it): fail closed.
- **A4. Exactly once.** The first message that passes A2 ends the wait: the temporary record is deleted, so a replay or
  a second message cannot decrypt.
- **A5. Kind `0x02`:** the linking is cancelled, the state wiped, the user told.
- **A6. Both confirmations.** A reply of kind `0x01` is held in memory until the local user has also confirmed the
  account number on this device (spec §3.2 step 3: "both confirm"; the number is the one of
  `PendingLinking::account_number`, own account, not the step-2 check code). "The numbers differ", cancel or the timeout
  wipe it, and nothing is signed.
- **A7. The key.** Canonical; different from the temporary device key; absent from the account's join (neither
  active, standby nor revoked: a new device has a fresh key, and a revoked key could not be listed again anyway, ADR
  0014 §2.4). Otherwise the linking ends.
- **A8. The grants are checked, not yet stored.** Each canonical, for a network of the account's verified
  `IdentityDoc`, at most one per network; otherwise the linking ends. They stay in the `Zeroizing` plaintext until A9.
- **A9. Step 4.** The device takes the lowest **free** device id in the account's join: an id that no active and no
  standby key holds (ADR 0011 §2.6, merge list, points 2 and 4; an id whose holders are all revoked may be reused). It signs
  `DeviceList` v+1 that lists the permanent key under it (the gate of E8 authorised this linking; no second prompt inside
  the same pending state, and a new linking needs a new gate) and publishes it first (ADR 0014 §2.4 order). **Only after
  the publication succeeded** it stores the grants of A8 under the ADR 0021 §2.5 store rules with the sender address (own
  `AccountId`, `SHA-256("pigeon.device-address.v1" || permanent key)`), so a failed publication never leaves grants for a
  key that no `DeviceList` lists; a failed publication ends the linking and drops them. Then it wipes the pending state
  and hands the grants that did not fit the provisioning (2.8.2) to the overflow delivery of 2.8.6, which runs after
  step 4, outside the pending state and under its own deadline (LV13). No `DeviceList` publish request starts
  after the LV10 deadline and none is retried after it. If a publish request was sent and no answer arrived by that
  deadline, the existing device fetches the `DeviceList` to learn the result before it drops the A8 grants. What the
  next own `DeviceList` does after a failed publication is the failure rule below. A `STALE` answer raises the version
  only to that of the verified list the node serves (ADR 0014 §2.9). A `CONFLICT` answer makes the existing device fetch
  the served list, merge it and publish v+1 (ADR 0014 section 5, follow-up F6), so it also raises the version only to
  that of a verified served list; a `CONFLICT` that the served list does not explain ends the linking and is not
  retried (`StepFourError::DeviceListConflict`). A9 signs at most LV15 lists in all.

**A9 when the publication fails (rule D2(i) of review SL-PS697).** Every `DeviceList` v+1 that A9
sent may have reached a node, whatever came back: no answer, a transport error, the timeout, a refusal (`STALE`,
`CONFLICT` or any other code) or a fetch that does not list the key. The list is signed by the account and kept in the
profile before it leaves, so anyone who holds its bytes can publish it later (a refusing node that lies included),
and every contact or node that joins it holds the offered key K as active from then on: a join never drops an
addition (ADR 0011 §2.6, merge list, point 3), only a tombstone removes K. So when A9 ends without returning K as listed after at
least one of its publish requests left the device, the next `DeviceList` this device signs, whatever it is for:

1. is signed above `max(kept, held, fetched)`: the versions of the last list A9 kept in the profile and sent, of the
   list this device holds, and of the verified list it fetches before it signs, over the join of those lists;
2. revokes K, under the device id the kept list gave it (ADR 0011 §2.6, merge list, points 1 to 3: K is never valid again, under
   any id; a revoked key stays revoked in every merge, so the tombstone also covers an earlier `STALE` round that
   listed K under another id; and the id is free again for another key).

It neither discards the kept list (another list at the kept version would be a fork that every holder of the first
reports, ADR 0014 §2.9) nor publishes the kept bytes again unchanged (they list K, whose grants A9 dropped). The
tombstone rides on the next list that an action of the user signs behind its own gate (a new linking behind E8, a
revocation, spec §3.2): the rule adds no signature without a gate.

*The window until that list (decision of card PS-727, on the opinion of review SL-PS714).* Until the user's next
change of the device list, K stays listed wherever a node took v+1 (R12). A publication of its own that revokes K as
soon as A9 fails is **not** part of v1. It would need a signature without a gate outside the pending state (spec §3.2
asks for the password or user presence before any `DeviceList` is signed) or a new prompt of its own; it would follow
a publication that has just failed, so it needs a persistent retry job, which is a new denial-of-service surface; and
it burns a kept version. What it would buy is availability only: K's holder is the device whose check code the user
confirmed, which holds the seed anyway (T18), or nobody after the wipe at LV12, so a lingering K exposes no message and gives no authority. Instead,
the user interface offers the gated action: after an A9 failure the client offers "remove the unfinished device", the
device list marks K as a linking that did not finish, and the confirmation of the gated action that carries the
tombstone names the extra revocation (card PS-729).

*Scope.* The rule is decided by one fact, whether at least one A9 publish request left the device (a flag set when the
first request is handed to the transport), never by the error variant A9 ends with. Inside: an unknown outcome (no
answer, a transport error, the timeout, a fetch afterwards that fails or does not list K); a refusal (`CONFLICT` or any
other code); a `STALE` whose fetch, verification or merge then fails, or that the served list does not confirm
(`StaleNotConfirmed`); a signing or profile error in round 2 or 3 after a `STALE`; `DeadlineOver` after a `STALE`;
`VersionFloorNotReached`. Outside: no request sent (`DeadlineOver` before the first request, a signing or profile error
in round 1); success; `StepFourError::GrantsNotStored` (the key is listed and the device is linked, R14). After
`STALE` rounds every list sent names K, and the kept list is the last of them.

*The record of K.* The offered keys are a set in the profile, so the rule survives a restart of the existing device
(the pending state does not). K is added in the same compare-and-swap that keeps the list (`keep_published_records`),
before the first request leaves, and removed in the same transaction that stores the A8 grants, so "listed and
grants stored" and "K recorded" never hold together. On `GrantsNotStored` the entry is removed on its own, since the
device is linked. A crash between the answer "applied" and that transaction, or a removal that fails, leaves K recorded,
and the next own list revokes a device that was linked: fail closed, the user links it again (R12). An entry is
removed once a kept list of this device revokes K. A crash between the keep and the first request also leaves K
recorded; its later tombstone names a key that no list listed, which is harmless (ADR 0011 §2.6, merge list, point 6: an unknown key
is added as revoked and changes no holder). Each key is read back from the profile through the canonical check
of a device key (ADR 0001 §2.9); an entry that fails it is local corruption and stops the signing of the next list
(as an own record that does not verify).

Residuals R12 and R13 (section 4). Built (card PS-710): the profile keeps the offered-key record
described above (`crates/sdk/src/profile/own_records/offered_keys.rs`), and the next list this device signs, for any
purpose, is signed above `max(kept, held, fetched)` and revokes K. Tests: the linking fails at publish, the user links
again, the second linking succeeds with a version above the kept one and K stays revoked; a lost answer where the node
stored the list ends the same way.

**Recovery needs a `DeviceList` and takes its device id from the join (A9 applied to recovery; follow-up of review SL-PS026Q).** The recovery (spec §3.5, flow F08) refuses an account whose node serves its
`IdentityDoc` but no `DeviceList` (`RecoveryError::DeviceListMissing`, `begin_recovery` in
`crates/sdk/src/recovery/candidate.rs`). ADR 0014 §2.4 writes the `DeviceList` second, so a node that holds the first
and not the second is behind or withholds it, and starting from an empty list would pick device id 1 and list a device
that the real list does not know (ADR 0011 §2.6, merge list, point 4). The recovery stops before it creates anything, and the user
tries another node. The device id is the lowest free id in the join of the lists the recovery fetched, joined with the
kept list when a profile of this recovery exists (A9, "the lowest **free** device id in the account's join"), never
the id of an empty list. Today the join holds the list of the one node the recovery was given; asking every node of
the `DeviceList` swarm and joining each answer is card PS-694, and the number of nodes, the quorum and the timeout are
not fixed in the spec or here.

**The recovery from the seed after a publication that may have reached a node.** The recovery
(spec §3.5, flow F08, `crates/sdk/src/recovery/`) makes a new profile, signs `DeviceList` v+1 that lists that
profile's own permanent key K′ under the lowest free id, keeps the list in the profile and publishes it with the
`STALE` rounds of LV15. Each list it sent may have reached a node for the reasons of A9: a refusing node can keep
validly signed bytes and pass them on. Unlike K in A9, K′ has exactly one holder, the new profile. A recovery that removed its new profile after a refusal (after `CONFLICT`, any other refusal code and
`VersionFloorNotReached`, and after every error that follows a `STALE`: a fetch, verification or merge that fails,
`StaleNotConfirmed`, a signing or profile error in a later round, `DeviceIdTaken` included) would drop the kept list
and K′ together, so the failure rule could not apply:
no later list of the account knows K′ or the kept version. Wherever such a list was taken, K′ is then listed without
a holder; the next recovery, which no longer knows the kept version, can sign a list at that same version, an
equal-version fork whose additions a contact that holds the lost list does not take (ADR 0011 §2.6, merge list, point 6); and when
another device took K′'s id in between (the `DeviceIdTaken` case), K′ may be the larger key and hold that id at those
holders, which makes the real device a standby key that revokes itself and links again (point 4). Decision: **the
rule is made to hold by keeping the recovery profile until a verified list settles K′**.

1. *Scope.* As in A9, one fact decides, never the error variant: whether at least one `DeviceList` publish request of
   the recovery left the device (a flag set when the first request is handed to the transport). Before it (the
   profile cannot be made, no room for the publication, the connection fails, the first list cannot be signed or
   kept) nothing left the device and the profile is removed, as today. From it on, **every** failure keeps the
   profile: the split into `NotStored` and `MaybeStored` by error variant in `publish_listing` is replaced by that
   flag. The kept list and K′ are then in the profile by construction (`keep_published_records` stores each list,
   which is already the join of the fetched list and the new entry, before the request that carries it, and K′ is
   the profile's own device key), so the recovery needs no separate record of offered keys. In the same
   compare-and-swap as the first keep, the profile records that its listing is **unconfirmed**: the mark lives in the
   own-records store record that `keep_published_records` replaces, so it is written and read with the list, and it is
   decoded strictly (one byte value for each state, anything else is local corruption, as an own record that does
   not verify). The mark survives a restart and is cleared only when a verified list that a node serves lists K′ as
   the active holder of its id (the read-back of `read_back`, or the fetch of point 2). While it is set, the profile
   does not open as a `DeviceIdentity`: no send, receive, linking or revocation; only the finishing operation of
   point 2 and the giving up of point 3 take it.
2. *The next start.* A profile whose listing is unconfirmed is not yet a usable identity. The client offers to finish
   the recovery, and the SDK operation that does it takes the result of a password check or a presence confirmation
   (the spec §3.2 rule for every signature of a `DeviceList`, enforced in the operation, not only in the client), so
   no list is signed without a gate. It fetches and verifies the list a node serves; a fetch that serves no list, or
   a list that does not verify, is a failure of the operation. It joins the served list to the kept list and then
   decides, in this order:
   1. The verified **served** list revokes K′: the recovery is over. The profile is removed (a revoked key is never
      valid again, ADR 0011 §2.6, merge list, point 1) and the user recovers again.
   2. K′ is revoked only by the device's own kept list (a revoking list of case 3 or of point 3 whose publication did
      not settle: a refusal, three `STALE` answers, a lost answer): the device signs the join, which keeps the
      tombstone, above `max(kept, fetched)` and publishes it with the rounds of LV15. Only once a verified served list
      shows K′ revoked is the profile removed. Removing it on the kept tombstone alone would lose both K′ and the
      kept version while a node may still serve an earlier kept list that lists K′.
   3. Another key that is not revoked also carries K′'s id in the join: the device signs the join with K′ revoked,
      above `max(kept, fetched)`, and publishes it with the rounds of LV15. Once a verified served list shows K′
      revoked, the profile is removed and the user recovers again (on the same path, with a fresh key and the lowest
      free id). From the next start on, a recovering device never shadows a device that holds the id. Between the
      failure of `activate` and that start, K′ may hold the id over the real device at the holders of a kept list
      that lists it (ADR 0011 §2.6, merge list, point 4): availability only, as in R12, and the next start ends it.
   4. The served list lists K′ as the active holder of its id: the listing is confirmed, the mark is cleared, and the
      recovery goes on with the bundle and the one-time prekeys (the resume of card PS-693). A publication that an
      earlier attempt had started is finished with the exact signed bundle and batch the profile kept in its record
      `publication.pending.v1` before the first request left, never with a bundle signed again (card PS-738). The one
      answer that is signed again is `STALE` to a resend after a purge: the bundle is signed again at
      `max(own, reported) + 1` only when `reported <= own + 1 024` (`own` is the highest bundle version this device
      signed), once per message, with a new batch of new one-time keys, written with the
      counter `publication.signed.v1` before the request leaves (ADR 0014 §2.6 rule (b), §2.9; card PS-962). A publication
      kept for a node that never returns is not closed here (card PS-1097) and keeps refusing.
   5. Otherwise (K′ is the only key of its id in the join, not revoked, and the served list does not list it): the
      device signs the join above `max(kept, fetched)` and publishes it with the rounds of LV15, which lists K′ again.
      K′ has its holder, so listing it again is correct. A list at the kept version is never signed again (a fork,
      ADR 0014 §2.9), and the kept bytes are not published again unchanged (a node that refused them as `STALE` has a
      floor at or above their version).

   *The `STALE` rounds.* Each round of cases 2, 3 and 5 joins the verified list the node serves after `STALE` (ADR
   0014 §2.9) and applies cases 1 to 5 again to the new join before it signs: a round never lists K′ beside another
   key that is not revoked under its id, and once the join revokes K′ every later round revokes it. The lists of
   these cases are the join itself, signed again. `OwnListChange::ListRecovering` of the one signer (`sign_own_list`,
   `pigeon_core::own_list`) adds the device's entry with `DeviceSet::add`, which refuses a key that is already listed, so
   it signs only the first list of a run. A later round of the listing signs the key listed again under the id the
   kept list gave it, with `OwnListChange::ListedAgain`, which accepts only a key that is active under exactly that id
   with no other key that is not revoked on it; the rounds of the finishing sign the join with `OwnListChange::Rejoin`,
   the change that adds nothing.

   Every failure of this operation keeps the profile and the mark, and the next start runs it again; nothing retries
   in the background. **Confirmation does not lower the kept version**: case 4 may confirm on a served list below the
   kept one, and the own records stay at the kept version (their compare-and-swap refuses a lower one), so every list
   this device signs later, for any action and not only after a failure, is signed above the kept version as well as
   above the held and fetched ones.
3. *Giving up.* The SDK removes an unconfirmed profile in no other way than through a revoking list as in case 3: the
   gated operation signs the join above `max(kept, fetched)` with K′ revoked, publishes it with the rounds of LV15,
   and removes the profile only after a verified served list shows K′ revoked. A failure keeps the profile, and the
   next start is then case 2. Keeping a profile costs nothing in security (it is a SQLCipher profile like any
   recovered one); a key listed without a holder is what the rule avoids.
4. *A contact that took a lost list.* K′ keeps its holder until a list revokes it. Every list that point 2 or 3 signs
   is above the kept version, so a contact that holds the kept list, or an earlier one, joins it (ADR 0011 §2.6, merge list,
   point 4) and gets either K′ again, which the profile holds, or K′'s tombstone.

*What the recovery implements:* the flag that replaces the variant split in `publish_listing` and
`activate`; the unconfirmed mark in the own-records store record, written in the compare-and-swap of the first keep,
decoded strictly and cleared by `read_back` (a change of the store layout, so the security lead reviews it); the
refusal to open a profile with the mark as a `DeviceIdentity`; the gated finishing operation with the five cases of
point 2 and its `STALE` rounds, with a signer of a given join; the gated giving up of point 3; the kept version in the
floor of every later own list; `discard_new_profile` only before the first request or after a verified served list
revokes K′; the documentation of `activate` and of `RecoveryError` (`DeviceIdTaken`, `DeviceListConflict`,
`VersionFloorNotReached`, `StaleNotConfirmed` and `Sdk` no longer say that the profile was removed once a request
left). Tests: a recovery refused with `CONFLICT` after the first request, and one whose fetch after a `STALE` fails,
keep the profile with the mark; one that fails before the first request removes it; opening a profile with the mark
as a `DeviceIdentity` is refused; the next start confirms a list the node took and goes on; a next start whose id
another key took publishes a list above the kept version that revokes K′ and only then removes the profile; a giving
up whose publication fails keeps the profile until a verified served list revokes K′ (case 2 on the next start); a
`STALE` round whose served list adds another key under K′'s id signs a list that revokes K′; a next start whose node
serves no list keeps the profile; the finishing operation and the giving up sign nothing without the gate; and a
mutation control that removes the profile on a refusal again. Residual R17 (section 4) covers a profile that is lost
outside the app before its listing was confirmed.

**Notes on A9 (from review SL-PS697).**

- **Publish success is not read back (F4).** An answer "applied" ends A9 with K listed: the grants are stored and the
  overflow delivery starts (2.8.6, D0) without a fetch that shows the node serves the list. The recovery reads its list
  back (`read_back` in `crates/sdk/src/own_list/endings.rs`). A node that answers "applied" and keeps nothing (it lies,
  or loses its database after the answer) makes the existing device hold grants and an overflow for a key that no node
  lists: the new device wipes at LV12 (2.8.5), D1 finds no bundle until LV13 (R14), and the next own list carries K as
  active from the kept bytes, a key without a holder (R11). Review SL-PS697 rated it information only. It is
  accepted because the new device's own verified wait (2.8.5) is the end-to-end check, and a read-back would show only
  that one node served the bytes once. A read-back as in the recovery is a possible follow-up.
- **The request timeout does not count suspend (F5).** The remaining time is read from the suspend-counting monotonic
  clock (LV10, PS-233) before every publish request, so no request starts after LV10. The request is then bounded by a
  `tokio` timeout of that remaining time, and the `tokio` timer runs on the runtime's own monotonic clock, which need
  not count the time the device is suspended. A request in flight across a suspend can therefore end after LV10; its
  answer is taken as it comes ("applied" lists K and stores the grants; no answer leads to the fetch above). Bytes
  that reach the node after the new device wiped at LV12 leave K without a holder (R11); an overflow delivery that
  starts after LV13 delivers nothing (R14). Accepted in review SL-PS697: the property that counts, no request starting
  after LV10, holds.

**Why a correspondent cannot get its key listed.** A1 needs a pending linking and its exact temporary identity; A2
needs the keys of a session that only the existing device and the temporary identity's holder share; A4 allows one
message; A6 needs the local user's own confirmation. The only party that can produce an accepted reply is the holder
of the temporary identity whose check code the user confirmed at E8, which is also the device that received the seed.
The temporary device key is never listed in a `DeviceList`.

**Tests the implementing card must ship** (PS-024; real libsignal, no fake crypto; every refusal with a planted-bug
control that skips the check and is then accepted):
`a_reply_from_a_grant_holder_that_does_not_decrypt_on_the_pending_session_is_dropped`,
`a_prekey_message_naming_the_temporary_identity_is_refused`,
`a_reply_without_a_pending_linking_is_dropped`,
`a_second_or_replayed_reply_is_ignored`,
`a_confirmed_reply_waits_for_the_local_safety_number_confirmation`,
`a_local_mismatch_wipes_the_pending_linking_and_signs_nothing`,
`a_refused_reply_cancels_the_linking`,
`the_pending_linking_ends_at_the_timeout`,
`a_restart_ends_the_pending_linking`,
`a_second_linking_is_refused_while_one_is_pending`,
`a_reply_that_decrypts_but_does_not_parse_ends_the_linking`,
`a_reply_key_held_in_the_join_is_refused`, `a_reply_with_the_temporary_device_key_is_refused`,
`a_non_canonical_reply_key_is_refused`,
`a_reply_grant_for_a_network_outside_the_identity_doc_is_refused`,
`the_new_device_replies_only_after_r3_confirms_the_initiator`,
`device_list_v_plus_1_lists_exactly_the_reply_key_and_is_published_before_the_new_bundle`.

#### 2.8.5 The new device after the reply (F-R2b)

After it sent the reply of kind `0x01`, the new device waits for a verified `DeviceList` of the account, with a version
above the one the provisioning carried (N2) and the one the CB1 rule R3 fetched (ADR 0011 §2.6, 2.8.1), that lists its
permanent device authentication key as an active holder. The device id under that key becomes the device id of the new
device. The wait has a hard deadline: **12 minutes after the instant the new device accepted the provisioning (N6)**
(value LV12), measured on a monotonic clock that counts the time the device is suspended. No event moves the deadline.
The 12 minutes are the 10 minutes in which the existing device may still apply the reply (LV10, counted from the earlier
send of the provisioning) plus 2 minutes for a publication in flight at that deadline to reach the nodes the new device
asks. A reply that would be sent later than 10 minutes after the acceptance is not sent: the existing device has already
ended the linking, so the new device wipes as below at once. While it waits, the new device fetches the `DeviceList`
every 10 seconds on a class N connection (ADR 0021 §2.13), from a different node of the network at each fetch when more
than one is reachable, and verifies each answer fully (signature under the account identity of the seed, canonical form,
the join rules of ADR 0014 §2.4). One network that serves such a list is enough; the device carries it to its other
networks itself (spec §4.7 step 1). The wait ends early, with the wipe, when a verified list with a higher version lists
the key as revoked, or when the user cancels. A higher list that does not name the key does not end the wait (a
concurrent change by another device is merged into a later version). Success is activation: only then does the device
write its profile, the seed, its keys and the carried grants to its store, and publish its bundle (ADR 0014 §2.4,
linking order). Until activation nothing is on disk.

**The wipe** at the deadline, at a revocation or at a cancel removes everything received and made since N1: the seed,
the carried grants, the profile and its root key, the permanent device key, and the keys of the mailboxes it registered.
The device then says that linking did not finish on the other device and offers to start again. A new invitation, with
new values (2.1), starts only when the user asks, never by itself, so no publish token is spent and no code is shown
with nobody at the screen. The mailboxes it registered stay at their class U nodes, unlinkable and unused (residual
R10). A restart of the app during the wait ends it, as in 2.1. If the existing device then applies the reply,
`DeviceList` v+1 lists a key that no device holds; the user removes it from the device list (residual R11).

*Own-device notice (ADR 0027, Proposed, card PS-798):* A9, the failure rule and the recovery pass their intended change to the keep (ADR 0027 §2.3), and the new device takes the `DeviceList` of the provisioning frame as its first observed set and observes the activation list (ADR 0027 §2.6).

#### 2.8.6 The grants that did not fit: the overflow batches

**What is given.** At E9 the existing device splits every grant the account holds into the entries the provisioning
carries (2.8.2, "Which entries the message takes") and the **overflow**: the rest, in the canonical entry order of 2.8.2
(`sender_account_id || sender_device_key_hash || network_id`, strictly ascending). The overflow is a snapshot taken at
E9. It waits in the pending-linking state (2.8.4) and, after an A9 that published `DeviceList` v+1 and stored the
reply's grants, leaves it as the ordered list of carried grants that `LinkedDevice::take_overflow()` returns
(`crates/sdk/src/linking/existing/step_four.rs`): each item is a sender device address and a write-grant record (ADR
0021 §2.5), held in a secret type that has no `Debug`, `Clone` or `Display` and wipes the private write key on drop.
This section decides how that list reaches the new device. It changes nothing in the provisioning layout, the reply,
A1 to A8 or the publication of `DeviceList` v+1. What A9 does when that publication fails is not part of this section.

**Four questions this section answers.** (a) The body of a batch, its version and its padding bucket; (b) which session
seals it, given that the temporary session is one-shot (2.8.1, A4) and that the new device's bundle exists only after
`DeviceList` v+1 (ADR 0014 §2.4, linking order); (c) how the existing device learns where to write (the card asks for
the node address of the new device's mailbox), given that the reply carries a grant and no node address; (d) the order
of the steps, the acknowledgement and what happens when a write fails, on both devices.

##### Options for the session (question b)

| Option | How | Security cost | Verdict |
|---|---|---|---|
| B1. More messages on the temporary session | The existing device sends the overflow as further messages on the temporary session: into the temporary queue before the reply, or into the new device's mailbox after it | Breaks the one-message rule of the reviewed construction (2.8.1: one message each way; A4 deletes the record at the first reply) and keeps the temporary session's keys alive on both devices for longer. The temporary queue holds at most 4 blobs of 256 KiB with a 1 GiB quota (ADR 0021 §2.7, per-queue cap) and lives only until the end of the grace (180 s); its blobs draw on the shared linking reserve, where a queue is sure of 256 KiB only (R8) and which can be full beyond that. It cannot carry a large overflow | Rejected |
| B2. A second one-shot linking session | The reply also carries a fresh prekey of the new device, and the existing device starts a second session to it before `DeviceList` v+1 lists the new key | A second way to build a session target without a `DeviceList`, which the ADR 0011 §2.6 amendment allows exactly once (the verified linking target, 2.8.1); a new construction with its own review; the reply layout and A3 change | Rejected |
| B3. The first ordinary own-device session, from the new device's published bundle | After step 4 the new device publishes its bundle (2.8.5, activation); the existing device fetches it, verifies it under `DeviceList` v+1, starts an ordinary session (ADR 0011 §2.6, I1 to I4, provenance `0x02`) and sends the overflow as the payload of session-starting messages | Nothing new: the session, CB1, the first-message frame and decrypt-then-bind are the existing ones. The send rule of ADR 0021 §2.5 holds (a state started here from a verified bundle of a device the account's verified `DeviceList` lists), and so does the accept rule (an own device, on a bound session). The costs are operational: the existing device keeps the overflow in memory until the bundle appears (minutes, bounded by LV13), and the bundle fetch spends one one-time prekey of the new device | **Chosen** |
| B4. The new device asks | After activation the new device starts an ordinary session to the existing device and sends a request; the existing device answers on that bound session | The same primitives as B3, plus a request payload, plus a `DeviceList` fetch (CB1 rule R3) before the existing device may send a grant on a session the peer started (ADR 0021 §2.5: a bound session at `0x01` sends no grant), plus routing of an own-device request on the existing device. No security gain over B3 | Rejected |

B3 is the session ADR 0021 §2.5 already names: an account with more grants than one provisioning holds sends the rest
"as ordinary own-device messages". The transport is option C4 below (the new device's intro queue, not its mailbox),
which changed the transport words of ADR 0021 §2.5 and §2.11 (they said "by `Put` into the new device's mailbox");
section 8 lists that change.

##### Options for the address (question c)

| Option | How | Security cost | Verdict |
|---|---|---|---|
| C1. A node address in the reply | The step-3 reply carries, per network, the node where the new device registered its mailbox | Changes the reviewed reply layout and its strict parse (A3). The address goes stale when the new device moves or the node leaves, while the grant stays valid, so it helps one write only. It answers the question for one writer: every correspondent that later writes to the new device, and the new device writing the reply itself, face the same question | Rejected |
| C2. A record that names the nodes of a device's mailboxes | A public or replicated record maps a device to the nodes of its mailboxes | Undoes ADR 0021: a mailbox appears in no record, so that no node can link a mailbox to a device or an account | Rejected |
| C3. `Put` into the new device's mailbox through the network's gateway | The existing device writes with the reply's grant through a node of that network, which locates the mailbox (spec §4.4: any node acts as a gateway), as every grantee writes | **Ties the mailbox to the account for its whole life.** In v1 the envelope header names the sender in clear until the adapted sealed sender of milestone M4 (card PS-1081), so every node that stores mailbox M reads from stored data that account X wrote session-starting blobs into M right after X's `DeviceList` v+1, and from then on every correspondent's blob into M (its sender header in clear) gives those nodes the contact graph of X, for as long as M exists. That breaks, for every newly linked device of an account with an overflow, the user decision of 2026-10-24 that a node cannot link a mailbox to an account (ADR 0021 §1.1); keeping it would be a user decision. It also loses the overflow, until the swarm cards (PS-124, ADR 0014 O1), when the new device registered its mailboxes only at nodes the existing device does not know | Rejected |
| C4. The new device's intro queue at the node that serves its bundle | The existing device writes each batch with `ReserveIntro` and `PutIntro` (ADR 0021 §2.7) into the intro queue of (own `AccountId`, new device id) at a custodian of the new device's one-time prekey pool, which it learns in D1 when that node serves the bundle; the new device reads it with `ReadIntro` and confirms it | **No new link.** The queue is named by the account by design (ADR 0021 §1.3, §2.7) and no correspondent's blob ever passes through it for this, so no mailbox is tied to the account and no contact graph is shown. The custodian learns that the existing device's source prefix wrote some blobs into the queue of X's new device right after `DeviceList` v+1, so a coarse count of the grants beyond the provisioning (R15), and nothing else. No new wire, no new request and no node rule changes: the node cannot tell a batch from a first message (the blob is opaque, ADR 0021 §2.7). It removes C3's interim loss when the bundle comes with a one-time prekey, since only a custodian serves one (ADR 0014 §2.6 rule 1) and the address then comes with the bundle; a bundle served without one, by a node that holds a replica of the bundle and no pool, names no custodian, and until the swarm cards (ADR 0014 O1) no candidate of D5 may be one (R14). The costs are operational, all within ADR 0021 §2.7 as it stands: **(1) tickets**, one per blob, under the intro limiter, where the bucket per requester per target device binds (10 per hour with a burst of 5, Q1): 5 blobs at once, then one per 6 minutes, so at most 7 within LV13, and a ticket that `PutIntro` refuses is spent; **(2) bytes**, the limits of ADR 0021 §2.7: the queue cap `max(budget / 64, 1 MiB)`, the existing device's source prefix at most `1 / d` of it in that queue (256 KiB at the default `d` of 4, at the validation floor and at a 1 GiB quota; `Q` blobs of 256 KiB at a quota of `Q` GiB), and its share `max(budget / 64, 256 KiB)` over all queues of the node: one blob of 256 KiB at a time, freed only when the new device confirms it, so the writer paces (D6) and the new device reads every fetch interval while it expects grants; the share also counts the existing device's other unconfirmed intro blobs at that node; **(3) not replicated**: a blob lives only at that node, and is lost if the node leaves before the new device reads it (R14); **(4) a shared queue**: strangers who fill the new device's queue delay the batches until LV13 (R14); it takes 4 source prefixes, since one prefix holds at most a quarter of the queue (ADR 0021 §2.7), and a batch that waits unread takes only the existing device's quarter, so it does not shut strangers out of the queue. Capacity: about 650 to 1 500 grants per batch (Room, below) and up to 7 tickets, so about 4 500 to 10 000 grants beyond the provisioning within LV13 when the new device confirms in time; an account with more, or a late confirm, leaves the rest to the intro fallback (R14) | **Chosen** |
| C5. A mailbox of the new device registered only for the overflow, never granted to correspondents | The new device registers one extra mailbox, the reply carries a grant for it, and the existing device `Put`s the batches there | The reply layout and its strict parse change (A3), and the existing device stores the reply's grants as account-wide received grants under store rule 2 of ADR 0021 §2.5 (one grant per sender and network), so a second grant of the new device in one network needs a new record kind or an exception to that rule. The address problem of C3 stays (the overflow is lost until the swarm cards when no known node holds the registration). The extra mailbox is still tied to the account by its nodes (no correspondent writes there, so no contact graph), and v1 has no deregistration, so it stays as an orphan (as R10). More change and more loss than C4 for the same privacy | Rejected |

C4 is chosen because it keeps the user decision of 2026-10-24 whole (no mailbox is ever tied to an account) without a
user decision of its own, and because every cost it has is an availability cost that ADR 0021 §2.7 already bounds and
that the intro fallback heals (R14). C3 and C5 fail on privacy and on the interim loss; C1 and C2 on the reviewed reply
and on ADR 0021.

##### The batch (question a)

Each batch is the payload of the first-message frame (ADR 0011 §2.6: version 1, the CB1 binding, the sender's
`IdentityDoc` and `DeviceList`, then the payload) of one session-starting message. Version 1, every integer
big-endian:

| Offset | Bytes | Field | Rule |
|---|---|---|---|
| 0 | 1 | `batch_version` | `0x01`; any other value is refused |
| 1 | 2 | `grant_count` | entries in this message, at least 1 |
| 3 | ... | `grant_count` entries | the entry encoding of 2.8.2: `sender_account_id (32) \|\| sender_device_key_hash (32) \|\| write-grant record`, the record read with `WriteGrant::parse_prefix` |

- **One encoding.** The payload is exactly `3 + sum of entry lengths` bytes (no trailing byte; the zero run belongs to
  the padding layer); the entries are strictly ascending in the order of 2.8.2, which also forbids two entries for one
  (sender, network) in one message. An empty batch is never sent and is refused.
- **Consecutive ranges.** The writer fills the first batch with the longest prefix of the overflow that fits, the next
  batch with the longest prefix of the rest, and so on. The reader checks the order inside a message only: across
  messages, a repeated (sender, network) meets the store rules of ADR 0021 §2.5 (rule 4 ignores the same grant, rule 2
  refuses another mailbox id), so no state across messages is needed for safety.
- **No counter fields.** A batch carries no total, index or batch count. The total is already in the provisioning
  (`total_grant_count`), and the new device counts entries against it (below); a field that the reader does not need
  is a second encoding waiting to happen (1.3).
- **Room.** `258 048 − 5` (padding header) `− 73` (frame) `−` the two records `− 3`: 84 bytes more than the room of
  the provisioning (its header is 87 bytes), so about 650 to 1 500 entries per batch with the records of 2.8.2.
- **Padding (LV14).** The rule of PS-477 Q2, as for every first message other than the provisioning: the smallest
  padding bucket that holds the frame, never below 16 KiB (ADR 0011 §2.6), which also meets the minimum size of an intro
  blob (ADR 0021 §2.7, `PutIntro` and "Padding of intro blobs"). Every batch but the last fills the largest
  plaintext anyway, so only the last one can be smaller; the reader uses the normal session-start unpad. Padding every
  batch to the 256 KiB bucket would also hide the size of the last batch, but it would be a second named exception to
  Q2 (a user decision, as LV8 was) and would need its own unpad path; it is not proposed (R15 states what the sizes
  tell).
- **Secret exit (ADR 0001 [A1], ADR 0021 §2.5).** Each padded plaintext is built in one `SecretPayload`, the grants
  written with `WriteGrant::append_to` or `ReceivedWriteGrant::append_to`, and leaves it only by the session's encrypting exit. The padding
  functions (`padding::pad_session_start`, `padding::pad_ratchet`) and frame functions that return a `Vec<u8>` are not
  used for a batch, as for the provisioning (2.8.1).
- **Kind.** In v1 a payload that a device receives from a device of its own account is a grant batch and nothing else
  (a copy of each message to the user's other devices is Phase 2, spec §8). The versioned payload envelope of spec §8,
  seam 1 (card PS-313) must reserve a type tag for the grant batch; from then on the batch travels as the body under
  that tag, with this layout unchanged.

##### The existing device: order of the delivery (question d)

- **D0. Start.** The delivery starts when A9 returns the linked device, that is after `DeviceList` v+1 is known to be
  published and the reply's grants are stored; an empty overflow starts nothing. It takes the overflow
  (`LinkedDevice::take_overflow()`), the new device's id and permanent key, and the deadline LV13, and holds them in
  memory only, never on disk or in a log. One delivery exists per linked device; a delivery does not block a new
  linking. If A9 ends with the key listed and the reply's grants not stored (`StepFourError::GrantsNotStored`), A9
  returns no linked device, so the overflow is dropped with the pending state and counts as not delivered (R14).
- **D1. Wait for the bundle.** Every 10 seconds (the fetch interval of LV12, a proposal) the existing device asks a
  directory node of one of the account's networks, on a class N connection (ADR 0021 §2.13), a different node at each
  fetch when more than one is reachable, for the bundle of (own `AccountId`, new device id). A bundle is used only when
  it verifies under the key that the account's `DeviceList` (the held list joined with the fetched one, as in step
  four) lists as the active holder of that id (ADR 0014 §2.6). An answer without a bundle continues the wait. The node
  that served the verified bundle, and the network it belongs to, become the first candidate of D5: a bundle served
  with a one-time prekey comes from a custodian of the new device's pool (ADR 0014 §2.6 rule 1), which is where its
  intro queue is (ADR 0021 §2.7). A bundle served without a one-time prekey may come from a node that holds a replica
  of the bundle and no pool (one-time prekeys are never replicated, rule 1): that node is then no custodian, and until
  the swarm cards (ADR 0014 O1) no other candidate of D5 may be one either, so the batches can be lost (R14).
- **D1a. Watch the list (D1 to D7).** At every fetch interval from D1 until the delivery ends, the existing device
  also fetches the account's `DeviceList` on a class N connection, verifies it fully and joins it with the held list
  (as in step four). A joined list in which the new key is no longer the active holder of its id ends the delivery at
  D8 before the next request. The custodian also refuses a `PutIntro` once the device's active key is no longer the one
  that made it a custodian (ADR 0021 §2.7, step 2), so a revoked device receives nothing more at that node either way.
- **D2. Session.** From the verified bundle, an ordinary session start: I1 to I4 of ADR 0011 §2.6, provenance `0x02`, a
  record in the session store like any other. No new session path. Both ends hold the same account identity key; this
  is the first own-account session in the code, hence its own test (below).
- **D3. Fresh versions.** For each entry, the existing device reads the grant its store holds for that (sender,
  network) and uses it when its registration version is higher than the snapshot's (a rotation that reached this device
  after E9). The store has no delete in v1 (ADR 0021 §2.5), so every entry is still held.
- **D4. Seal everything first.** The batches are made as above and sealed in order on the session (I3: on a copy,
  committed after the check), all of them before the first write. Each plaintext is wiped once sealed, and the overflow
  list is wiped after the last batch is sealed, so private write keys are in memory in clear only until then. The
  delivery keeps the sealed blobs (ciphertext) for the writes.
- **D5. Where.** The intro queue of (own `AccountId`, new device id) at the candidate node, on a class N connection:
  first the node that served the verified bundle (D1), then the other directory nodes of that network that the
  existing device asked in D1 or step four, then those of the account's other networks in the byte order of
  `network_id`. `ReserveIntro` gives the same answer for "no ticket" whatever the reason (ADR 0021 §2.7, step 1), so a
  refusal moves to the next candidate; when every candidate refused, the round starts again after one fetch interval.
  No write into a mailbox of the new device and no write grant is used: a ticket is the only permission (ADR 0021
  §2.7).
- **D6. Order and pacing.** One blob at a time, in batch order: `ReserveIntro`, then `PutIntro` of that blob on the
  same connection within the ticket's life. The next blob only after the node stored the previous one, and only after
  two fetch intervals (20 seconds, a proposal with LV12), in which the new device, which reads every fetch interval
  while it expects grants, has read and confirmed it; at the default divisor, from the validation floor up to a 1 GiB quota, the existing device's source prefix may hold one blob of 256 KiB in that queue (the per-(prefix, queue) sub-cap of ADR 0021 §2.7; at the floor its share over all queues is one such blob too), so a write sooner would be refused as full and spend its ticket. All the
  blobs go to the node that stored the first one while it stores them; a later candidate only after a refusal.
- **D7. Answers and retries.** Every retry sends the same sealed bytes under a new ticket. A blob is never sealed
  twice, so the new device never receives one batch as two different messages, and a copy stored twice, or at two
  nodes, decrypts only once (libsignal refuses a message key it has already used).

  | Answer | What the existing device does |
  |---|---|
  | `ReserveIntro` issues a ticket | `PutIntro` of the blob on the same connection |
  | `ReserveIntro` refused (one answer for the limiter, a node that is not a custodian, and a key that is no longer active) | the next candidate of D5 with the same blob |
  | `PutIntro` stored | the next batch, after the pacing of D6 |
  | `PutIntro` refused as full (the queue, the source prefix's part of that queue, its share or the intro budget) | the same node, the same blob, a new ticket, after two fetch intervals (the bytes free when the new device confirms) |
  | Any other refusal of `PutIntro` (for instance a ticket that expired) | a new ticket at the same node at once, once; then the next candidate of D5 with the same blob |
  | A transport error or no answer | the next candidate; the same node again after one fetch interval |

- **D8. End.** The delivery ends, and wipes everything it holds, at the first of: the last blob stored (success); the
  deadline LV13; a joined `DeviceList` in which the new key is no longer the active holder of its id (D1a: revoked, or
  the id given to another key); the local user's cancel; a restart of the app (memory only). No request starts after
  the deadline; a request already in flight may finish. Success tells the local user that linking finished. Any other
  end with batches left tells the local user, with the number of grants delivered and not delivered, that the new
  device did not receive every contact's write permission and will ask those contacts the first time it writes to
  them. The SDK reports the same outcome as an event. Nothing about a delivery is ever silent on the existing device,
  except after a restart, where the new device's count (below) carries the information.

**Acknowledgement.** The custodian's "stored" answer to a `PutIntro` is the only acknowledgement the existing device
acts on; v1 has no end-to-end acknowledgement from the new device for a batch. The device that suffers from a loss is
the new device, and it detects the loss itself by counting against the total the provisioning announced. An end-to-end
acknowledgement would need a new own-device payload and a send on the bound session after R3, and after its deadline
the existing device could not act on it anyway. The encrypted acknowledgements of spec §4.4 are the general mechanism
once they exist.

##### The new device

- **Reading.** While the record `linking.overflow.v1` (below) exists and less than LV13 has passed since activation,
  the new device reads its intro queue at every node to which it published a prekey batch (its custodians, ADR 0021
  §2.7) every fetch interval (LV12, a proposal), with `ReadIntro` on a class N connection (ADR 0021 §2.13); after that,
  at its normal intro reads. It confirms a blob (PS-162) only after the store transaction for that blob committed, or
  after it dropped the blob, so a crash in between leaves the blob to be read again. A blob read again whose message
  key libsignal has already used is dropped and confirmed; its grants were stored with it, or, if the crash came
  between the session commit and the store transaction, they are missing and heal as below.
- **Acceptance.** A batch arrives as a session-starting message in the intro queue from a device of the account's own
  `AccountId`; it is never shown as a message request. The new device opens it with decrypt-then-bind (ADR 0011
  §2.6): the frame's `IdentityDoc` verifies and is the account's own; the frame's `DeviceList` verifies and, joined
  with the list the new device holds (v+1 or later), lists the sender's device key as the active holder of the
  sender's device id; CB1 verifies with this device as responder. Then the payload parses strictly as above. A message
  that fails any check is dropped, logged without content, and does not count. Anyone can write into an intro queue
  with a ticket (ADR 0021 §2.7), so these checks, not the queue, are what admits a batch (T22). The new device sends
  nothing on that session for the batch, so it needs no CB1 rule R3 fetch for it.
- **Accept checks of ADR 0021 §2.5.** As for the provisioning (2.8.3, the accept-check table), except that the carrier
  is the second one ADR 0021 §2.5 names: a bound session with a device that the account's verified `DeviceList` lists
  as active. The record is strict and canonical; the network must be one of the account's own `IdentityDoc`; the check
  against the original sender's `IdentityDoc` is deferred to the first write with that grant, as in 2.8.3; the store
  rules 1 to 5 apply under the record name `grant.v1.<sender device address>.<network id>`. The grants of one batch and
  the count update below are written in one store transaction.
- **Counting.** At activation (2.8.5), when the provisioning's `total_grant_count` is larger than its `grant_count`,
  the new device writes, in the activation transaction, the store record `linking.overflow.v1` (no secret): `format (1)
  = 1 || initiator (32) || expected (4, BE) || received (4, BE)`, exactly 41 bytes, where `initiator` is the sender
  device key hash (2.8.2) of the device that sent the provisioning, `expected = total_grant_count − grant_count` and
  `received = 0`. Only a batch whose sender device key hash equals `initiator` counts; an accepted batch from another
  active own device still has its grants stored and changes no count. A counted batch sets `received` to `received +
  grant_count`, computed as a checked addition in `u64` (it cannot wrap); when the sum reaches or passes `expected`,
  the record is removed in that same transaction (the set is complete), otherwise the sum, which is then below
  `expected` and so fits 4 bytes, is written back. The record is read strictly: any other length or format byte is
  refused whole and shown as "incomplete", never read as complete. A batch that arrives when no record exists
  (complete, or dismissed) still has its grants stored under the rules above and changes no count. libsignal opens each
  sealed message once and the writer seals each batch once (D4, D7), so a batch is never counted twice; only a holder
  of the initiator's key could send a counted batch that inflates the count, and that device already holds the seed
  and the account (T18).
- **A missing or late batch.** The new device works normally while the record exists. For a correspondent it holds no
  grant from, it writes through the intro path that ADR 0021 §2.7 already gives a device without a valid grant ("A
  contact that lost its grant": a ticket under the intro limiter, padded to at least 16 KiB), and that correspondent's
  device answers with a grant-only message (ADR 0021 §2.5), because the new device is an active device of an accepted
  correspondent. So a missing grant costs one intro write and one grant-only answer per correspondent device, and heals
  itself. A late batch is accepted whenever it arrives.
- **What the user sees.** While the record exists and less than LV13 has passed since activation, the device shows,
  and the SDK reports, that write permissions are still arriving from the other device, with `received` of
  `expected`. LV13 after activation is an upper bound of the existing device's deadline, since activation comes after
  E9. After that time, and at any start of the app while the record exists (the monotonic clock does not survive a
  restart), it says that some contacts' write permissions did not arrive and that Pigeon asks each of those contacts
  the first time the user writes to them. The user may dismiss the notice, which removes the record; nothing else
  depends on it.

**Tests the implementing card must ship** (real libsignal, no fake crypto; every refusal with a planted-bug control
that skips the check and is then accepted):
`the_provisioning_always_carries_the_existing_device_own_grants`,
`the_overflow_is_the_rest_in_the_canonical_order`,
`no_batch_is_sent_before_the_new_device_bundle_verifies_under_the_device_list`,
`an_ordinary_session_between_two_devices_of_one_account_starts_binds_and_opens`,
`a_batch_is_sealed_on_an_ordinary_session_started_from_the_new_device_bundle`,
`the_batches_cover_the_overflow_in_order_without_a_repeat`,
`a_batch_carries_the_store_version_when_it_is_higher_than_the_snapshot`,
`the_batches_go_to_the_intro_queue_of_the_node_that_served_the_bundle`,
`no_batch_is_written_into_a_mailbox_of_the_new_device`,
`a_refused_ticket_moves_to_the_next_candidate_node`,
`the_next_batch_waits_two_fetch_intervals_after_the_previous_one_was_stored`,
`a_full_intro_queue_is_retried_with_the_same_sealed_bytes_and_a_new_ticket`,
`no_request_starts_after_the_overflow_deadline`,
`the_device_list_is_fetched_at_every_interval_and_a_revocation_ends_the_delivery`,
`a_batch_from_a_stranger_or_a_correspondent_session_is_dropped`,
`a_batch_from_a_device_that_is_not_active_in_the_own_device_list_is_dropped`,
`a_batch_with_an_unknown_version_no_entry_a_wrong_order_or_a_trailing_byte_is_refused`,
`a_batch_is_never_shown_as_a_message_request`,
`a_batch_is_confirmed_only_after_its_grants_are_stored`,
`the_overflow_record_counts_batches_and_is_removed_when_complete`,
`only_batches_from_the_initiator_device_are_counted`,
`the_received_count_is_a_checked_addition`,
`a_late_batch_is_stored_after_the_record_is_gone`,
`a_malformed_overflow_record_reads_as_incomplete`,
`a_restart_of_the_existing_device_ends_the_delivery`.

### 2.9 Replay

| What is replayed | Where | Outcome |
|---|---|---|
| A captured bundle, at the same node while live | step 9 | answered as applied; no new slot, no longer life |
| A captured bundle, later | step 4 | refused once `created_at_ms` is more than `W` (300 s) old |
| A captured bundle, within `W` after its close or expiry | steps 4 to 13 | accepted again, charged to the replayer's prefix; it opens an empty queue that only the temporary device key can read, and that key is gone (R3) |
| A captured bundle, at another node | that node | the same; the existing device uses only the node of the code |
| A provisioning, into the same queue | N6 | ignored (same account) |
| A provisioning, to another invitation | N1 | does not decrypt (another temporary identity) |
| A `ReadIntro` or `CloseLinking` proof | the node | node-bound, one-time nonce, purpose checked (ADR 0021 §2.4) |
| An old code (a photo of an old QR) | node, E6, new device | the node no longer serves the bundle after 120 s; E6 refuses a stale one; the new device has wiped the identity |

**What "single-use" means (spec §3.2: the code "works once").** The fetch is not single-use (2.6.4: a racing
observer would lock the user out). The invitation is used once because: the new device accepts at most one account's
provisioning and then closes the invitation (N6, N7); the existing device provisions a temporary `AccountId` at most
once (E7); and the node deletes the bundle, the binding and the queue at the close or at expiry (2.6.3). The spec sentence is read this way (spec §3.2 step 1 states it).

### 2.10 Squatting and exhaustion

- **A chosen `AccountId` cannot be squatted.** A temporary queue is bound only by a bundle signed under a key whose
  hash is that id: choosing the id of a victim needs a SHA-256 preimage. The real `AccountId` of an account needs its
  identity private key, and is refused anyway when the node stores that account (step 10). A live temporary id cannot
  be taken over (step 10: other bytes are `DENIED`).
- **The per-prefix cap is per prefix.** An attacker fills only its own prefix's 2 slots, unless it shares the user's
  prefix (a carrier-grade NAT, the same LAN or the same reverse proxy, ADR 0014 §2.7). It cannot fill another prefix's
  slots.
- **The global cap** (16 by default) takes at least 8 prefixes at once to fill. To hold it, a prefix may publish 10
  bundles an hour and each lives at most 180 s, so one prefix keeps on average 0.5 slots: holding all 16 for good takes
  about 32 prefixes publishing at their limit. The user's new device then gets `QUOTA_EXCEEDED` and uses another node.
- **The temporary queue and the reserve** keep the ADR 0021 §2.7 residuals, bounded as R2 and R8 state them: one
  prefix cannot fill the temporary queue, since it holds at most a quarter of it; a code observer blocks the
  provisioning with 4 prefixes, or with one ticket from the existing device's own source prefix (R2); and four
  prefixes at their share can fill what the earmarks leave of a default reserve, so that the node refuses the next
  invitation at publish (16 prefixes after a restart, R8).
- **The cap alone does not protect the reserve (R8, closed by the earmark of PS-601).** Four prefixes that each publish their own invitations and write their 1 MiB share of blobs into the temporary queues they opened (a prefix holds at most 256 KiB of one queue, ADR 0021 §2.7, so each spreads its share over 4 of their 8 queues) hold a default reserve of 4 MiB while the global cap (16) still
  admits other invitations. A user's invitation is then accepted, the user confirms and types the password, and the
  provisioning fails at `PutIntro` with "full". The user starts again, at another node. **Closed by card PS-601:**
  every live invitation earmarks 256 KiB of the reserve at publish (step 13), and the node counts a queue as holding
  the larger of its stored bytes and 256 KiB. The reserve admits a write, or a new invitation, only while the sum of
  those holdings stays inside it. A queue that has not yet received its provisioning therefore always finds the room
  for it, and a user's invitation that the node admitted cannot fail at `PutIntro` for the reserve. The four prefixes
  can still fill everything that is not earmarked, and then the node refuses the user's next invitation at publish
  with `QUOTA_EXCEEDED` (T20): the user learns it before any password and tries another node. The earmark is memory
  only and goes with the invitation (end of the grace, `CloseLinking`, restart).

### 2.11 What each actor learns

The node of the code stores the provisioning and the reply path's blobs like any intro and mailbox blob, so the clear
envelope header and the libsignal `PreKeySignalMessage` (both carry the sender identity key in clear,
`crates/core/src/envelope.rs`, spec §4.8 "Swarm node" row) name the **real account** of the existing device to it.
The adapted sealed sender of milestone M4 (card PS-1081; spec §1, decision-log row of 2026-11-08) removes the header;
until then v1 does not hide this.

| Actor | Learns | Does not learn |
|---|---|---|
| Node of the code | that a device publishes an invitation (its IP, prefix, time); the temporary keys and `AccountId`; from the provisioning's envelope and `PreKeySignalMessage`, **the real `AccountId` of the linking account and the existing device's id**, with the existing device's IP; the new device's IP from the publication and the reads. Together: **"account X is adding a device, now at IP Y"**, and the two devices' addresses linked; from the two `AccountId`s it holds, the check code and the account number of step 3, which are not secrets (2.4, R6) | the seed, the grants, the grant count (with LV8), the nonce, the permanent device key (inside the reply) |
| The node that stores the existing device's mailbox (step-3 reply) | that the temporary identity wrote to that mailbox (header), when, and from which address | the reply's content |
| The custodian of the new device's intro queue (overflow batches, 2.8.6, option C4) | that the existing device's source prefix wrote blobs into the intro queue of X's new device soon after X's `DeviceList` v+1 appeared (the queue is named by the account by design, ADR 0021 §2.7); from the number of blobs and the bucket of the last one, a coarse count of the grants beyond the provisioning (R15) | the grants, their senders, the seed, any mailbox of the new device |
| A wrong node named by an edited code that relays the provisioning (T8) | the same as the node of the code | the same |
| Another node (no part in it) | nothing | — |
| Network observer | encrypted traffic to the node and its timing | everything in it |
| Someone who sees the code | the node address, the temporary `AccountId`, the fingerprint, the nonce; can fetch the bundle, write into the queue within the limiter, and send a provisioning of an account it holds (caught by N6 or at step 3) | the seed; the queue's contents (needs the temporary device key); a way to close it; the real account |
| Existing device | the temporary identity and its keys | nothing secret of the new device |
| New device | the account (by design, after the gate) | — |

**Spec §4.8 requirement (to apply, section 8):** a row "Node of a linking code | that an account adds a device, when,
and the addresses of both devices (the provisioning names the account like any blob, until the adapted sealed sender of milestone M4, card PS-1081); not the
seed, the grants or their number | Not protected in v1".

### 2.12 Strings for the registry

| String | Bytes | Kind | Input it separates | Use |
|---|---|---|---|---|
| `pigeon.linking-bundle.v1` | 24 | signing domain (identity key) | `XEdDSA` by a temporary identity key | the linking bundle (2.3) |
| `pigeon.linking-fingerprint.v1` | 29 | hash prefix | SHA-256 of a 1 881-byte linking bundle | the fingerprint of the code (2.4) |
| `pigeon.linking-close.v1` | 23 | signing domain (device auth key) | `XEdDSA` by a temporary device key, node-bound | the close proof (2.6.5) |
| `pigeon.linking-confirm.v1` | 25 | signing domain (device auth key) | `XEdDSA` by a temporary device key, node-bound | the confirm of the temporary queue (2.6.8, ADR 0001 [A29]) |

The four are prefix-free against each other and against every registered string (no registered string starts with
`pigeon.l`), follow `pigeon.<purpose>.v<N>`, and start with `p`. They are rows of the ADR 0001 [A4] table and lines in
`IDENTITY_KEY_SIGNING_DOMAINS` (the bundle), the hash-prefix list (the fingerprint) and `DEVICE_AUTH_SIGNING_DOMAINS`
(the close and the confirm) of `crates/proto/src/signing_domains.rs`; that table and those lists are checked against
each other by tests. No HKDF info is registered (2.1).

### 2.13 Requirements this ADR places on other cards

- **PS-594 (crypto-engineer; node side).** `TemporaryIdentity` and `sign_linking_bundle`; `LinkingBundle` parse and
  the staged `VerifiedLinkingBundle::verify` (`parse`, `check_keys`, `CanonicalLinkingBundle::verify`; 2.2, 2.3,
  2.6.2), so that the node runs steps 9 to 11 of 2.6.1 before step 12, with the fingerprint and the close proof; the
  verified linking target, buildable only from a `VerifiedLinkingBundle` (2.8.1, ADR 0011 §2.6 as amended); the wire
  of 2.5 with its caps; the node order of 2.6.1, lifetime 2.6.3, fetch 2.6.4, close 2.6.5, limits 2.6.6 (two node
  settings), storage 2.6.7; `open_linking_queue(&VerifiedLinkingBundle)`; the registry rows of 2.12 (ADR 0001 [A4],
  the lists, the ADR 0011 table row); the zeroize test bound to field types (2.1); the tests of section 6 item 12.
- **PS-024 (sdk-engineer; the flow).** The new device of 2.1, N0 to N8 (2.8.3) and the reply of 2.8.4; the existing
  device of 2.7, 2.8.1 and A1 to A9 (2.8.4); the code and parser of 2.4; the payload of 2.8.2 and the reply built in a
  `SecretPayload`; the provisioning unpad with the 258 048-byte floor (new production code, 2.8.1); the tests of 2.8.4;
  the e2e test of F06 with the attacks of section 3 that a test can drive (T1, T5, T8, T9, T10, T11, T19), on
  native and, under flow F24, on the web (2.14). T12 is driven on real nodes by `tests/it/linking_new_device/observer.rs`
  (PS-972, 2.8.4); the F06 test (`tests/f06_link_device.rs`) drives the equal-number case of step 3.
- **Node intro card (PS-601).** Earmarks 256 KiB of the linking reserve per live invitation (R8, 2.10) and refuses an invitation the reserve cannot hold at publish.
- **F-R2a (decided in ADR 0026; LV11 chose option (a) on 2026-10-25, which left the gap that ADR 0026 closes).** Under
  option (a) of 2.14, an account that lives only in private networks cannot finish linking without the hints of ADR
  0026: the step-3 `Put` into the existing device's mailbox and the R3 `DeviceList` fetch go to a private network, and
  the new device has no `pnet` key and no membership certificate. **Decided in ADR 0026 (Accepted: security-lead
  approval, round 2, 2026-10-25; the user chose its option H with M as the fallback on 2026-10-25, decision D1).** A
  client never holds the `pnet` key or a certificate and a client endpoint admits any `PeerId`, so the gap is
  reachability, not a credential. ADR 0026 decides: a trailer of client-endpoint addresses after the grant entries of
  the provisioning payload (2.8.2; up to 8 addresses per private network of the account's `IdentityDoc`, never the
  public network, no credential of any kind); a check E7a before the gate (2.7); parsing of the trailer in N3 and a
  new step N9 that decides where the new device sends (2.8.3), and the network that carries the reply (2.8.4); and, as
  the fallback (option M), the user pastes or scans a node address while the pending linking lasts, when the new
  device reaches no network for which the payload carries the existing device's own grant (ADR 0026 §4.4). It changes
  nothing PS-594 builds. **Applied by card PS-606:** the exact text that ADR 0026 section 9 gave (git 79d8b74) for 2.7 (E7a), 2.8.2
  (the trailer and the payload length), 2.8.3 (N3 and N9), 2.8.4 (the target network of the reply) and 2.14 is in this
  ADR. **What is still open:** ADR 0026 leaves the byte value of the public network id open (spec §4.2 does not define
  it; card PS-605), which it requires before code, so N3 names the public network id without a value. **Status of the code:** the trailer, E7a, N3 and N9 are built by card PS-608, so the shipped SDK has no E7a yet and a private-only account still cannot link a device; the shipped SDK writes and reads `provisioning_version` `0x01` without the trailer.
- **F-R2b (decided, LV12; 2.8.5).** The new device waits for a `DeviceList` that lists its permanent key until 12
  minutes after it accepted the provisioning, then wipes everything and the user starts a new linking.
- **SDK follow-up (the overflow delivery, 2.8.6).** `plan_grants`
  (`crates/sdk/src/linking/grants.rs`) keeps the existing device's own grants in the provisioning: today it takes the
  longest prefix of the canonical order, so for an account with many grants whose senders sort before the existing
  device, its own grant falls into the overflow and the new device cannot send the reply
  (`LinkingError::NoGrantForTheInitiator`). Then D0 to D8 on the existing device (with the intro writes of D5 to D7),
  the batch writer and its strict reader, the new device's intro reads, acceptance and confirm, the record
  `linking.overflow.v1` and the user-facing outcome, and the tests of 2.8.6.
- **Card PS-723 (the plan's networks, 2.8.2).** `plan_grants` keeps only the grants whose network the `IdentityDoc` of
  the frame lists, for the own grants and the others, and `total_grant_count` counts only those. Test:
  `the_plan_carries_only_grants_for_networks_of_the_identity_doc`.
- **PS-313 (versioned payload envelope, spec §8 seam 1).** Reserve a type tag for the own-device grant batch; the body
  under it is the batch layout of 2.8.6, unchanged.
- **Documents** (section 8): the texts this ADR needs in other documents; all are applied.

### 2.14 Which network, and which address (decided: option (a), LV11)

**Facts.** The new device has no account, so it holds no `pnet` key and no membership certificate: the gate of a
private network refuses it (spec §4.2, ADR 0003). Out of the box it knows only the public network's bootstrap nodes.
A browser reaches a node only over WebRTC-direct (ADR 0005 W5); a native client dials QUIC in the public network
(spec §1, "Network"). Flow F24 runs F06 on the web. The code carries one address.

**Option (a): linking runs only through nodes of the public network.** The new device publishes at a public node and
writes that node's address; the existing device dials it in the public network, also when the account lists only
private networks.

- For: the code layout of 2.4 stays as it is; no private gate changes; every new device can do it.
- Against: the metadata of 2.11 (the account adds a device, both addresses) goes to a public node's operator even for
  an account that chose private networks only; the existing device must be able to reach the public network; every
  public node that serves linking must offer WebRTC-direct for F24.

**Option (b): a network and transport selector in the code.** A byte before `node_address` names the network (`0x00`
public; `0x01` a private network, followed by its network id) and the address kind.

- For: an account kept off the public network can link through a node of its own network.
- Against: the new device still cannot pass a private gate, so (b) needs a new admission rule at private gates for a
  linking-only connection (publish, read and close of one temporary queue, nothing else), which is a new design that
  no ADR has, with its own review; the code layout changes (a new prefix such as `psw2`, ADR 0012 V16); more parser
  surface.

**Decision: option (a), confirmed by the user on 2026-10-25 (LV11).** In v1 linking runs only through nodes of the
public network, with the address-hint rule of E2 (the `/p2p` peer id authenticates; any address of that peer id in
the public network may be dialled, so a browser and a native device can meet at one node). Option (b) cannot work
without the private-gate design and may come later as `psw2`. Caveats that come with (a):

- **R7 metadata goes to a public node.** The node of the code is a public node, so its operator learns that the
  account adds a device and both devices' addresses (2.11), also for an account that chose private networks only.
- **Private networks are reached through hints (ADR 0026).** The provisioning carries client-endpoint addresses of the
  account's private-network nodes; the new device uses them for R3, the reply and its mailboxes. No credential is
  involved: a client never holds the `pnet` key and a client endpoint admits any `PeerId`.

**What does not depend on the choice:** the bundle (2.2, 2.3), the fingerprint, the wire (2.5), the node's checks and
lifetime (2.6), the existing device's checks E3 to E9, the provisioning (2.8) and the reply (2.8.4). Only the code
layout (2.4) and E2 would change under (b).

**Refusals under (a).** The membership gate of a private network applies to node-to-node connections only: the client
endpoint of a private-network node admits any `PeerId` (ADR 0026 §1.2, ADR 0018 §1 and O8), so a linking request from a
new device is **not** stopped before the handler. The handler of a node of a private network refuses it: every linking
request (`PublishLinkingBundle`, `FetchLinkingBundle`, `CloseLinking` and the `LINKING_CLOSE` challenge) is answered
`DENIED`, the same answer as a node without the service, with no state kept, no nonce issued and no publish token
spent. The mode is an internal setting of the node, never a wire flag or a client choice (card PS-610, ND1). The new
device then uses a public node (N0). An existing device that cannot reach the public network says "this device cannot
reach the node of the code".

## 3. Threat table

| # | Attacker | Attack | Defence | Result |
|---|---|---|---|---|
| T1 | Anyone, no key | **Squatting**: publish a bundle for a chosen `AccountId` (a victim's real or temporary id) to bind its queue to a key it chooses | `account_id` derived from the signed key (2.3); three signatures (step 12); stored-account and live-id refusal (step 10) | needs a SHA-256 preimage or the victim's identity key; refused |
| T2 | Anyone with the bundle bytes | Publish a victim's live bundle again, at the same node | step 9 | applied, nothing changes |
| T3 | Same | Publish it at another node | — | opens a queue only the victim's temporary device key reads; the cost is on the attacker's prefix |
| T4 | Many prefixes | Fill the per-node cap so that the user cannot publish | per-prefix cap 2, publish rate, cap derived from the reserve | needs at least 8 prefixes at once, about 32 to hold it; the user picks another node (R2). The rate map (ND5) is held at its cap with 512 distinct /56 prefixes at the default `--max-incoming-connections`, about 1.4 requests a second in total with invalid bundles; the lock lasts up to burst / per hour after the flood (30 minutes at the defaults, 1 hour at most), and its cost scales with `--max-incoming-connections` |
| T5 | Anyone | **Replay** of an old bundle, provisioning, read or close proof, or step-3 reply | 2.9, A4 | refused, ignored or harmless (R3) |
| T6 | A user behind the same NAT or proxy | Uses the shared prefix's 2 slots | per-prefix cap | the user cannot publish at that node while they last (R4) |
| T7 | Network attacker | Answers in the node's place, or alters the bundle in transit | E2: authenticated `PeerId`; encrypted channel; E4 | refused |
| T8 | Whoever edits the code | **Wrong-node QR**: the code names another node, `AccountId` and fingerprint kept | E2, E4; provisioning encrypted to the temporary identity | denial of service; that node learns the existing device's address and, if it relays the provisioning, the real account and that it adds a device (2.11, R5); no secret |
| T9 | Whoever edits the code | **Fingerprint substitution**: a fingerprint of its own bundle, with or without its own `AccountId` | E4, E5; the 80-bit check code at E8 | refused, or a visible check-code mismatch; matching 80 bits needs about 2^80 work in 2 minutes |
| T10 | Node of the code | Serves another bundle or a stale one | E4, E5, E6 | refused |
| T11 | Node of the code | Writes a provisioning of an account it holds into the queue (the bundle is public to it) | N4: it never sees the nonce | refused |
| T12 | Someone who sees the code | Writes a provisioning of an account it holds, with the nonce | N5 binds the seed to the sender; N6 refuses everything when two accounts were read; otherwise step 3 shows the observer's account number on the new device, which differs from the account number on the user's device and from the step-2 check code (tests: `an_observer_with_the_nonce_alone_is_accepted_and_the_new_device_shows_its_account_number`, `when_the_users_provisioning_lands_after_the_decision_the_two_account_numbers_differ`, 2.8.4) | the user refuses at step 3 (R6); never gets the user's seed |
| T13 | Someone who sees the code | Fills the temporary queue within the limiter | ADR 0021 §2.7 caps, per-(prefix, queue) sub-cap and share | linking is delayed; the user starts again (R2) |
| T14 | Someone who sends the user a code of its own | Social engineering: the user pastes it and confirms a check code the attacker dictates | spec §3.2 warning never to paste a code someone sent; required confirmation on the paste path; password or presence gate | not closable by cryptography; stated in the spec and the threat model §2.10 (R1) |
| T15 | A future quantum adversary that records traffic | Decrypts the provisioning later | PQXDH with the Kyber1024 prekey of the bundle | confidential; the classical signatures only matter during the minutes of the invitation |
| T16 | Someone who later reads the new device's memory or disk | Recovers the temporary identity and decrypts a recorded provisioning | temporary keys and the temporary session in memory only, wiped at the end; blob deleted at close or expiry | requires a live compromise during the minutes of linking, which yields the seed anyway; libsignal's own copies are a residual (R9) |
| T17 | Node of the code | Learns the account's contact count from the provisioning size | fixed 256 KiB (LV8, confirmed by the user) | not learned. The node does learn the account itself (2.11, R7) |
| T18 | Existing device or any seed holder | — | out of scope: it holds the account (ADR 0014 §2.4, ADR 0011 §2.6) | — |
| T19 | A correspondent that holds a write grant to the existing device's mailbox | Stores a fake step-3 reply naming the temporary identity, to get its own key listed in `DeviceList` v+1 | A1 to A6: only while linking is pending, only a `SignalMessage` that decrypts on the temporary state, once, after both confirmations | refused; the key that enters `DeviceList` v+1 comes only from the temporary identity's holder |
| T20 | Anyone | Fills the linking reserve with its own queues while invitations are still admitted | per-prefix share; the earmark of R8 (PS-601): an admitted invitation always finds its 256 KiB, and the node refuses a new invitation at publish when the reserve has no 256 KiB free; the user retries at another node | the user's next invitation is refused at publish (`QUOTA_EXCEEDED`, before any password) while the attackers hold the reserve (R8) |
| T21 | The custodian of the new device's intro queue, or a node on the path to it | Drops, refuses or never serves the batches | D5 to D7: other candidate nodes and networks until LV13; the count of `linking.overflow.v1` on the new device | the new device lacks those grants, says so, and reaches those correspondents through the intro path; nothing secret leaks (R14) |
| T22 | Anyone who knows the account and the new device id (a ticket is enough to write into an intro queue), or a correspondent | Stores a fake batch to plant a grant, for instance one for another mailbox id under a (sender, network), so that store rule 2 later refuses the true grant; or fills the queue to delay the true batches | 2.8.6 acceptance: decrypt-then-bind, the sender an active device of the account's own `DeviceList`, CB1; the intro limiter and caps of ADR 0021 §2.7 | a fake batch is dropped, since only a seed holder can send an accepted batch (T18); a full queue delays the batches until LV13 (R14) |
| T23 | A node that stores the new device's mailbox | Ties that mailbox to the account from batches written into it, and from then on reads the account's contact graph from the clear sender headers of every correspondent's blob into it | option C4: no batch is ever written into a mailbox of the new device (D5), so no node sees the account write into one | prevented; the custodian of the intro queue learns only the coarse count (R15) |
| T24 | A node that serves a stale `DeviceList` or the bundle of a key that is no longer active | Makes the existing device send the overflow to a device the account no longer lists | D1: the bundle verifies only under the active holder of the held list joined with the fetched one; D1a fetches the list at every interval and D8 ends the delivery when the key is no longer active; the custodian refuses `PutIntro` for a key that is no longer active (ADR 0021 §2.7); the node deletes the bundle of a key that is no longer active (ADR 0014 §2.6) | refused |

## 4. Residual risks

| # | Residual | Mitigation |
|---|---|---|
| R1 | A user who pastes a code someone else sent and confirms the check code that person dictates gives that person the account (T14) | Spec §3.2: warning on the paste path, required confirmation, password or presence gate; the account-number comparison of step 3 does not take the seed back |
| R2 | Linking denial of service at one node by many prefixes (T4) or by a code observer filling the queue (T13). **Queue-full residual (PS-700; bound reworked by PS-820, SL-PS820 F1 and F2), signed by the user on 2026-11-07 (the security-lead pick of review SL-ASK-1101, option a):** a code observer can stop the provisioning from being stored. `admit` (`crates/node/src/intro/ledger.rs`) refuses a blob when stored bytes plus its size are more than the queue cap, `max(budget / 64, 1 MiB)` with a budget of quota / 16, and when the writing prefix would hold more than a quarter of the queue (`--intro-prefix-queue-divisor`, 4 by default) in bytes or in blobs; a prefix also holds at most `budget / 64` over all queues. At the default 1 GiB quota and at the smallest budget (16 MiB, quota 256 MiB) the queue cap is 1 MiB and a prefix's quarter is 256 KiB, which is the size of the provisioning. **Same prefix as the existing device, same queue (F1, LOW, the queue path):** an observer behind the same source prefix (one household or office address, a carrier NAT, one IPv6 /56) needs **one ticket** and one blob of at least `MIN_INTRO_BLOB_BYTES` (4 KiB + 1 today, 16 KiB after PS-033; the test writes 16 KiB): the prefix then has less than 256 KiB of its quarter left, and the provisioning is refused as full until the reader confirms the junk (PS-828 retries). Before PS-820 the same effect took 4 tickets from one prefix. At a quota of `Q` GiB the quarter is `Q x 256 KiB`, and the observer needs `Q` tickets (`Q - 1` blobs of 256 KiB plus one more; inside the burst of 5 up to a quota of 5 GiB). **Same prefix, any other queue (F1, LOW, the share path):** a linking write also checks the node-wide share of its prefix (`PrefixShareFull`, `budget / 64`, 256 KiB at the smallest budget, 1 MiB at the default). Unconfirmed junk from the existing device's prefix in **any** queue of the node, a neighbour's harmless first message included, counts against that share. The temporary queue's confirm cannot free blobs of other queues, so the retry of PS-828 does not heal this path: it lasts until the readers of those queues confirm or the blobs expire (up to 30 days), and the only mitigation is another node. Cost: **one ticket** at the smallest budget (a share of 256 KiB, and any one blob of the prefix leaves less than the provisioning needs; no attacker is needed); about **4 tickets over 4 queues** at the default quota (the share must pass 768 KiB and a queue holds only 256 KiB of one prefix: three blobs of 256 KiB plus one more); one blob anywhere after a restart (F2). **Another prefix:** one prefix can no longer fill the queue. Stored bytes must pass the cap minus 256 KiB and one prefix holds at most a quarter of the cap, so three prefixes hold at most `3C/4`, which does not pass `C - 256 KiB` for `C` of 1 MiB or more: the observer needs **4 prefixes** at every quota, each with about one ticket per 256 KiB of its quarter (4 tickets at the default), seconds of work from 4 addresses. The per-target limit of 200 an hour has no burst of its own: about 40 prefixes at a burst of 5 drain it and the existing device then gets no ticket. Filling the answer with 64 blobs, which takes 13 prefixes (64 tickets at a burst of 5) and 16 KiB blobs, is the cost of pinning the reader to the first page, which N6 closes with the confirm (PS-827, PS-828); it is not the cost of this residual. **After a restart (F2, INFO):** the blobs the node restores count as one unknown-source share `U`, and with `U` of 768 KiB or more the share of every prefix, the existing device's too, is 256 KiB for as long as `U` lasts, up to 30 days (ADR 0021 2.7, "After a restart"); the provisioning still fits because an allowance never falls below one largest blob, but another unconfirmed blob of the same prefix in any queue of the node makes `PutIntro` refuse it as full (the share path of F1). A restart also gives a prefix up to 256 KiB more in one queue (its sub-cap plus 256 KiB per restart, and the blob sub-cap again, ADR 0021 section 4), so after 3 restarts one prefix can hold a 1 MiB queue of strangers; the temporary queue of an open invitation does not survive a restart (its rows are deleted when the node starts), so this does not reach an open invitation. The effect is availability only: a refused `PutIntro` stores nothing, and the integrity controls are N4, N5, step 3 and R6. Same class as R8, which closed the same failure for the reserve after the password; this one is a failure after the password through the queue cap. The bounds are pinned by `the_r2_bound_a_prefix_holds_a_quarter_of_the_queue_so_one_observer_blob_blocks_the_prefix` (`crates/sdk/tests/it/linking_invitation.rs`, real node, default quota; F1), `one_prefix_cannot_fill_an_intro_queue_but_four_prefixes_do` and `after_a_restart_a_prefix_is_held_to_one_largest_blob_and_without_one_it_holds_its_share` (`crates/node/tests/integration/intro_storage.rs`; the four prefixes and F2), `the_sub_cap_counts_a_linking_queue_too` (`crates/node/src/intro/ledger_subcap_tests.rs`), for the share path, `the_share_counts_across_the_linking_reserve_and_the_stranger_slice` (`crates/node/tests/integration/intro_storage.rs`), and, for the restart rows, `at_the_default_divisor_one_prefix_fills_one_queue_in_three_restarts` (`crates/node/src/intro/ledger_restart_tests.rs`) and `the_intro_blobs_survive_a_restart_and_the_temporary_queues_do_not` (`crates/node/tests/integration/intro_node.rs`) | The new device uses another node; the user starts again. The existing device retries `PutIntro` once the reader has confirmed and freed the bytes (built in PS-828, 2.8.3 "The existing device retries a put refused as full"); it raises the cost, it does not close the residual, since a finite queue can always be filled and the node cannot tell the existing device from an observer. The retry heals the queue path only: junk of the same prefix in other queues (the share path) is not freed by the confirm of the temporary queue, and lasts until expiry unless the user uses another node. Same class for the rate map: at its cap a new source prefix gets `QUOTA_EXCEEDED` until a bucket is full again (T4) |
| R3 | A closed or expired bundle can be published again by anyone holding its bytes until `created_at_ms + W`; it opens an empty queue whose key is wiped | Harmless by construction; the cost is on the publisher's prefix |
| R4 | Users behind one address share 2 live invitations per node (T6) | The new device uses another node |
| R5 | An edited code makes the existing device connect to a node of the editor's choice, which learns its address and, if it relays, what R7 says (T8) | The dial is authenticated and carries nothing secret; spec §3.2 warning |
| R6 | A code observer can race a provisioning of its own account; if the real one is not yet in the queue when the new device decides, the new device shows the observer's account number at step 3 (T12). Honest node: the user's own send then fails (the invitation is closed) and the user's device shows no number. Late put or a colluding node of the code: the user's device shows its own account number, the new device the observer's, and they differ | N6 catches it whenever both were read; step 3 catches it otherwise, before activation, when the user compares the two account numbers (2.8.4); nothing of the user's account leaks |
| R7 | **The node of the code learns that account X adds a device**, when, and the addresses of both devices: the provisioning's clear envelope header and `PreKeySignalMessage` name the account (2.11); so does a relaying wrong node (T8) | Not protected in v1 (spec §4.8, until the adapted sealed sender of milestone M4, card PS-1081); under 2.14 option (a) this node is a public node; the spec §4.8 row of section 8 states it |
| R8 | Four prefixes that fill everything of the linking reserve that is not earmarked make the node refuse the next invitation at publish (`QUOTA_EXCEEDED`, 2.10, T20). Closed part: an invitation the node admitted can no longer fail at `PutIntro` for the reserve after the password, because every live invitation holds 256 KiB of it (PS-601). The count of four assumes a node whose strangers' queues hold nothing from before its last start: with `U` of 768 KiB or more restored (ADR 0021 2.7, "After a restart"; SL-PS820 F2, INFO) a prefix's share is 256 KiB for up to 30 days, so filling a default 4 MiB reserve takes 16 prefixes instead of 4 | The user starts again at another node, before any password; the per-prefix share, the publish rate and the 2-bundle prefix cap bound the attackers |
| R9 | libsignal's prekey and session records and its copies of decrypted plaintext are not wiped (ADR 0001 §3, [A1], [A15]) for the temporary identity and the temporary session | Memory only, short-lived; process hardening (spec §3.4 invariant 4) |
| R10 | Orphan class U mailbox registrations after a wipe (no expiry for contact mailboxes; garbage collection is ADR 0021 O3) | Unlinkable and unused (2.8.5); ADR 0021 O3 |
| R11 | A key listed without a holder after a new-device restart or crash in the wait | The user revokes it from the device list (2.8.5) |
| R12 | After an A9 publication that ended without K listed, the list v+1 that lists the offered key K may still be held and served by a node: an answer lost after the node stored it, a fetch from a node that does not have it yet, a node that lies about its answer, or bytes that a refusing node keeps and passes on (every sent list is validly signed). Then (a) **K is listed while the existing device dropped the reply's grants**: a new device that sees the list before LV12 activates (2.8.5) with no grant for its mailboxes on the existing device and no overflow (D0 never starts); (b) **K is without a holder after LV12** when the new device did not see the list in time and wiped. K stays listed at every node that took v+1 until a list that revokes it is published | The A9 failure rule (2.8.4): the next own list is signed above `max(kept, held, fetched)` and revokes K, so every contact and node that joined v+1 learns the tombstone; a new device that activated under K is revoked by it and the user links again, and one still waiting wipes at once (2.8.5). Until that list, which comes with the user's next change of the device list, case (b) is the case of R11, and a lingering K can shadow, as standby, another device key under the same id (ADR 0011 §2.6, merge list, point 4), for instance one that another device of the account lists without knowing K. K is in the profile's record of offered keys from the keep before the first request until the A8 grants are stored, so a restart does not lose it; a crash between the answer "applied" and the storing of the grants leaves K recorded, and the next own list revokes a device that was linked (fail closed: the user links it again). A publication of its own that revokes K as soon as A9 fails is not part of v1 (A9, "The window until that list", decision of card PS-727: it would need a signature without a gate or a new prompt, a persistent retry job and a kept version, for availability only); instead the client offers the gated action "remove the unfinished device" and marks K in the device list as a linking that did not finish (card PS-729) |
| R13 | **Any transport error at the A9 publication ends the linking, fail closed**: a request that fails on the wire, an answer that does not come, or the timeout at LV10 is never followed by a second publish request, even with time left before LV10 and even when the request never reached a node; any refusal other than a `STALE` or a `CONFLICT` that a verified served list explains ends it too. One transient network fault costs the user a new linking | The result is read from one fetch of the `DeviceList` (A9): K listed there means the linking succeeded; anything else, a failed fetch included, drops the reply's grants and the user starts a new linking behind a new gate (E8), whose list revokes K (A9 failure rule, R12) |
| R14 | Overflow grants that do not reach the new device: the deadline LV13 passes; the existing device restarts; A9 lists the key without storing the reply's grants; the custodian leaves before the new device reads (an intro queue is not replicated); the bundle came without a one-time prekey from a node that is no custodian and, until the swarm cards (ADR 0014 O1), no candidate of D5 is one (D1); the intro limiter (at most 7 tickets within LV13) or a queue kept full, by strangers or by a confirm that comes late, stops the batches; or the account has more grants than about 7 batches hold (2.8.6, option C4, T21, T22) | Never silent: the existing device reports the numbers, and the new device counts against `total_grant_count` and says so. Each missing grant heals through the intro path of ADR 0021 §2.7 and the grant-only answer of ADR 0021 §2.5, at the cost of one intro write per correspondent device under the intro limiter |
| R15 | The custodian of the new device's intro queue sees the existing device's source prefix write blobs into that queue right after `DeviceList` v+1. The queue is named by the account by design (ADR 0021 §2.7), so no mailbox is tied to the account and no correspondent's blob shows the account's contacts; what is learned is the number of blobs and the bucket of the last one (Q2, LV14), a coarse count of the grants beyond the provisioning, for an account that has that many. When the custodian is also a node where the existing device reads its own mailbox, that node sees an account-named request and the class U reads from one address, the gateway residual of spec §4.8 that every intro write to a fixed custodian has (ADR 0021 §2.13, Q3) | Not protected in v1; stated in the spec §4.8 table (section 8) |
| R16 | Grants that the existing device receives after the snapshot at E9 (a correspondent accepted, or a grant rotated, before that correspondent sees `DeviceList` v+1) reach the new device only if D3 finds them as a higher version of an overflow entry | ADR 0021 §2.6 ("In flight") and §2.7 (the intro fallback) give the new device the grant at its first write; own-device sync (Phase 2) closes it |
| R17 | A recovery profile that is lost before its listing was confirmed (A9, recovery paragraph): the app data is deleted or the device is lost outside the app, or the user recovers again elsewhere and never finishes the first profile. The kept `DeviceList` that lists its key K′ may be held and served by a node (the reasons of R12), and K′ then has no holder. A later own list at the kept version, from another device of the account, is an equal-version fork: a contact that holds the lost list takes only its tombstones until a higher version reaches it (ADR 0011 §2.6, merge list, point 6). Where another device holds K′'s id, K′ can make it a standby key at those holders (point 4) | Availability only: K′'s private key was only in the lost profile, which also holds the seed under SQLCipher, so K′ gives no authority the seed does not (T18). Wherever a node serves K′, the device list shows it and the user revokes it behind the gate of spec §3.2, as in R11; a new recovery that fetches a list naming K′ takes another id (the lowest free id); every later own list that is signed after a fetch that serves the lost list is above the lost version. While the profile exists, the next start finishes the listing or revokes K′ (A9, recovery paragraph, point 2); between a failed `activate` and that start, K′ may hold the id over the real device at the holders of a kept list (point 4), availability only, as in R12 |
| R18 | A reply that arrives after the pending-linking state ended (the LV10 timeout, a restart of the app, a cancel) is not the linking handler's (A1): it goes to the normal handler, where a `SignalMessage` from the temporary identity has no session and is skipped, and a `PreKeySignalMessage` is an ordinary session start of an unknown account. The linking does not finish | Availability only: the new device wipes at LV12 (2.8.5) and the user links again. The blob is treated as one from any unknown account, which anyone can make with a fresh key; where this device provisioned that temporary identity and the provisioning reached it, its holder also holds the seed, so the normal path gives it nothing new. No rule drops such a blob by the E7 memory, which a restart clears too (PS-732) |

## 5. Alternatives rejected

1. **The temporary bundle as a directory record on `/pigeon/directory/0`.** It has none of a record's properties
   (floors, replication, admission), and the queue it opens lives in the mailbox protocol (2.5).
2. **Signing the bundle with the temporary device key.** The `AccountId` commits to the identity key only; ADR 0021
   §2.7 asks for the identity key.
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

## 6. Custom-construction checklist for the security lead

1. Every byte string that is hashed or signed has one encoding: fixed layout, exact lengths, canonical keys before
   hashing, canonical scalars, canonical multiaddr, canonical base32, canonical padding at a fixed size, ordered grant
   entries, the exact reply layout (2.2, 2.4, 2.8.2, 2.8.4).
2. Domains and the hash prefix are new, prefix-free, of the right key kind, and outside the libsignal and protobuf
   contexts (2.3, 2.12).
3. The temporary `AccountId` is derived, never received, at the node and at the existing device (2.3, E5).
4. The node binds a temporary queue only through `VerifiedLinkingBundle` (2.6.2); the existing device builds a session
   target without a `DeviceList` only from it (2.8.1, ADR 0011 §2.6 amended).
5. Counters and lookups precede signatures; a token is spent before signature work (2.6.1).
6. The nonce never reaches the node and is checked in constant time (1.3, N4).
7. The seed is bound to the sender's authenticated identity key (N5), and at most one account is accepted over every
   blob read (N6).
8. The key that enters `DeviceList` v+1 comes only from a `SignalMessage` on the pending temporary session, once,
   after both confirmations (A1 to A9).
9. The seed, the grants and the reply never leave `SecretPayload` in clear on the sending side, and are read without
   copies on the receiving side (2.8.1, 2.8.2, 2.8.4).
10. Temporary values and the temporary session live in memory only and are wiped; zeroize proven against field types
    (2.1).
11. Lifetimes are measured on the node's clock; no client value extends them (2.6.3, step 9).
12. **Tests PS-594 must ship** (real crypto, no mocks): a bundle signed by a foreign key, a hash mismatch (code
    `AccountId` against the key), a non-canonical identity key, a non-canonical scalar in each of the three signatures,
    a wrong length, an unknown version, a Kyber type byte other than `0x08` and a registration id out of range each
    leave no binding, and `ReadIntro`, `PutIntro` and `CloseLinking` on that id are `DENIED`; a byte-identical retry
    does not extend the expiry; a different bundle for a live id and a bundle for a stored account are `DENIED`; the
    third bundle of a prefix and the bundle past the global cap are `QUOTA_EXCEEDED` with no signature verified; a
    `created_at_ms` past `W` is refused with the node's time; fetch works until 120 s and not after; the queue works
    until the end of the grace and is gone after it, its blobs deleted and the shares released; a close with a proof
    for another node, another account or an `INTRO_READ` nonce is `DENIED`; a restart leaves no linking row; a session
    target without a `DeviceList` cannot be built except from a `VerifiedLinkingBundle` (compile-fail test); the
    `TemporaryIdentity` zeroize test bound to field types; frozen vectors for the bundle, the fingerprint, the code and
    the close proof; a planted-bug control that skips the bundle verification and is killed by those tests.
13. **Tests PS-024 must ship:** the list of 2.8.4, plus N6 over a queue with two accounts read in two rounds, and the
    provisioning unpad refusing every size but 258 048.
14. No hand-rolled primitive: `XEdDSA`, SHA-256 and the libsignal session only.
15. **Overflow batches (2.8.6).** No new primitive and no new session path: an ordinary session start from a bundle
    verified under `DeviceList` v+1 (I1 to I4), CB1 and the first-message frame, written into the new device's intro
    queue with the requests of ADR 0021 §2.7 as they are (option C4: no mailbox of the new device is ever written, so
    none is tied to the account). The batch layout has one encoding
    (version, exact length, strict order, no counter fields). The new device accepts a batch only from an active device
    of its own account's verified `DeviceList`, after decrypt-then-bind. Private write keys are in clear only inside
    `SecretPayload`, until each batch is sealed (D4). The provisioning always carries the existing device's own grants,
    and only grants of the networks its `IdentityDoc` lists. Only batches from the initiator count (`linking.overflow.v1`,
    a checked addition), and a list fetched at every interval stops the delivery to a revoked key (D1a).

## 7. Values and decisions

The spec has no number for these. The rows marked "confirmed by the user 2026-10-25" were decided by the user on
that day (relayed by the producer); **derived** rows follow from a spec rule or an existing decision (security-lead
review SL-R3 agreed) and need no separate decision.

| # | Value | Proposal | Rationale | Status |
|---|---|---|---|---|
| LV1 | Delivery grace after the 120 s invitation | **60 s** | Covers a scan in the last seconds, the check-code comparison, the password and a 256 KiB upload; every extra second lengthens the window in which a code observer can write into the queue and a slot of the reserve stays taken. The alternative is 120 s | **confirmed by the user 2026-10-25** |
| LV2 | Publish rate of temporary bundles per source prefix | **10 per hour, burst 5**, validated node settings (ranges 1 to 60 and 1 to 20) | The shape and numbers of the user's intro limiter (ADR 0021 Q1); a person links a device a few times a year; burst 5 allows retries; keeps the global cap from being held by few prefixes (2.10) | **confirmed by the user 2026-10-25** |
| LV3 | Largest raw text-code input, checked first | **1 024 bytes** | The largest canonical code is 542 characters (336 bytes in base32 plus `psw1`); 1 024 leaves room for grouping spaces, line breaks and 2-byte NBSPs; the spec gives this value to the linking card | derived |
| LV4 | Linking nonce | **16 bytes** (128 bits) | Unguessable by a node or anyone who did not see the code; keeps the code short | derived |
| LV5 | Bundle size | **exactly 1 881 bytes**, request cap **1 905** | A fixed layout needs no separate cap; the request cap follows from the wire rule of `limits.rs` | derived |
| LV6 | Node address in the code | **1 to 255 bytes**, binary multiaddr ending in `/p2p/<peer id>` | One length byte; holds DNS names and relayed addresses | derived |
| LV7 | Live temporary bundles per node | **`floor(linking reserve / 256 KiB)`**: 16 by default, 4 at the reserve floor | Derived from the user's reserve (Q10), no new knob; every live invitation earmarks 256 KiB of it (R8, PS-601) | derived |
| LV8 | Provisioning padding | **always the 256 KiB bucket** | Hides the account's grant count from the node; the reserve is already sized for it. **An exception to the user's rule PS-477 Q2** (smallest bucket, never below 16 KiB) | **confirmed by the user 2026-10-25** |
| LV9 | Clock window for `created_at_ms` | **`W` = 300 s** | Reuse of the user's replay window (ADR 0021 Q2, spec §4.5); no new number | derived |
| LV10 | Pending-linking timeout on the existing device | **10 minutes** after the provisioning is sent | The account-number comparison of step 3 is a human step on two screens; the state is memory only and a restart ends it anyway; shorter makes a careful user start again, longer keeps an unused temporary session alive | **confirmed by the user 2026-10-25** |
| LV11 | Network and address of the code (2.14) | **(a)** public network only, with the address-hint rule; caveats R7 and F-R2a (2.14) | (b) needs a private-gate admission design that does not exist; (a) changes nothing else | **confirmed by the user 2026-10-25** |
| LV12 | Wait of the new device for `DeviceList` v+1 | **12 minutes** after accepting the provisioning, hard cap, suspend-counting monotonic clock; fetch every 10 s | LV10 plus 2 minutes for a publication in flight; a shorter wait wipes a device that the existing device then still lists; a longer one adds nothing, since the device holds after a success what it holds while waiting | **Decided 2026-10-28 (user).** The 2 minute margin and the 10 s fetch interval are proposed values: the spec has no client request timeout |
| LV13 | Overflow delivery deadline on the existing device (2.8.6) | **17 minutes** after the provisioning is sent (E9), on the suspend-counting monotonic clock; bundle fetch every 10 s | Derived. E9 comes after the bundle was published, and the new device accepts a provisioning (N6) at the latest at the end of the read grace, 180 s after that publication (120 s invitation plus LV1), so N6 comes at most 3 minutes after E9. The new device activates and publishes its bundle at the latest 12 minutes after N6 (LV12). The 2-minute publication margin of LV12 lets that bundle reach the nodes the existing device asks. 3 + 12 + 2 = 17. The same bound, counted from activation, is the new device's display bound | Derived from LV1 and LV12. The 2-minute margin and the 10 s interval are the proposed values of LV12, revisited with it when the client request timeout exists; the pacing of two fetch intervals between batches (D6) is a proposal tied to that interval |
| LV14 | Padding of a batch message (2.8.6) | **The rule of PS-477 Q2**: the smallest bucket that holds the frame, never below 16 KiB | Every batch but the last fills the largest bucket anyway. Always padding to 256 KiB would hide the last batch's size but would be a second named exception to Q2 (a user decision, as LV8) and needs its own unpad path; not proposed (R15) | Derived from the user's rule PS-477 Q2 |
| LV15 | `DeviceList` versions signed per own publication: `MAX_LISTING_ATTEMPTS` (`crates/sdk/src/profile/own_records.rs`), spent by the one publication of the own list, `crates/sdk/src/own_list/engine.rs`, for A9, the recovery's listing and rounds, reconcile and the revocations | **3**, one value shared by both: the first list and at most two more after a `STALE` that a verified served list confirms (ADR 0014 §2.9); then the step ends (`StepFourError::VersionFloorNotReached`, `RecoveryError::VersionFloorNotReached`) | Each confirmed `STALE` means another device of the account published in between; three in a row is an account that changes faster than a person links or recovers. Each round costs one signature, one kept record, one publish request and one fetch with verification, so the bound also caps the work a node can cause with `STALE` answers. In A9 the LV10 deadline bounds the rounds as well (no request starts after it). One value, because the two loops publish the same record against the same node rule | **Decided (producer 2026-10-29, within the spec)**; no spec section sets it, and it is not derived. Revisit with the client request timeout. The code holds two constants with this value; one shared constant is a code follow-up |

Not open (already decided): the 2-minute invitation (spec §3.2), 2 live bundles per prefix per node (ADR 0021 Q10), the
linking reserve (Q10), the intro limiter (Q1, Q7), the 30-second challenge lifetime (spec §4.5).

## 8. Changes in other documents

Every text below is applied in the document it names.

- **ADR 0011 §2.2**: the record `LinkingBundle` with domain `pigeon.linking-bundle.v1` is a row of the tested table
  (the test `the_adr_0011_table_lists_exactly_the_identity_key_domains` compares the table with
  `IDENTITY_KEY_SIGNING_DOMAINS`); the device-auth domain `pigeon.linking-close.v1` is named.
- **ADR 0011 §2.6 (rule change)**: the CB1 bypass bullet no longer exempts the provisioning; it describes the verified
  linking target, the provenance and R3 of the temporary session on both sides, where each side holds it (memory
  only), and LV8 as a named exception to Q2; the decrypt-then-bind "bypass paths" sentence follows. The
  existing-device linking bullet says that the device never accepts a `PreKeySignalMessage` for the temporary address
  on the pending-linking temporary record or in the normal inbox while the linking is pending, and that after the
  pending state ended that address is an ordinary unknown sender under the rules of that section (2.8.4 A1).
- **ADR 0012 §2.2**: V5 and V6 name the two domains; V10 names the new messages and the challenge purpose; a row V16
  for the invitation format.
- **ADR 0021**: §2.4 the fourth challenge purpose "linking close"; §2.7 linking step 1 points to this ADR for O3 and
  the grace, step 2 pads to exactly 256 KiB (LV8); §2.13 lists the linking requests as class N; §2.5 "Received grants
  are account-wide", item 1, and the §2.11 bullet "PS-024 (linking) and ADR 0014 O3" send the grants that do not fit
  the provisioning through the new device's intro queue, never by `Put` into a mailbox of the new device (option C4 of
  2.8.6; transport words only: the session and the accept rule of §2.5 and the intro requests of §2.7 are unchanged);
  §2.7 "After the first message": a message from a device of the recipient's own account is never a message request
  (the grant batch).
- **ADR 0013 row 16**: the nonce is OS only, no domain; the temporary device key follows row 9.
- **ADR 0014 O3**: closed by this ADR.
- **ADR 0014 §2.4 and §2.9**: §2.4 "Linking order" has the A9 failure rule in one paragraph (the next own list above
  `max(kept, held, fetched)`, revoking the offered key) and points to the recovery paragraph of A9 (the recovery
  profile stays once a request left, until a verified list settles its key); §2.9 says that `STALE` raises a floor
  only up to the version of a verified list the node serves, and points to the same recovery paragraph.
- **Spec §3.2 step 4 and §4.8** (the overflow batches of 2.8.6): step 4 says how the grants that did not fit the
  provisioning reach the new device (through its intro queue, option C4), and the §4.8 table has a row for the
  custodian of a newly linked device's intro queue (R15).
- **Threat model** (`docs/security/threat-model.md`): §2.10 "M-code-shape" says what "works once" means; a §2.11 with
  the linking rows of this ADR; §3 names this construction.

**Applied by other cards:** ADR 0001 [A4] rows of the linking strings (PS-594; the confirm row [A29], PS-827); spec
§3.2 step 1 (single use), the text-code parser size (1 024 bytes), step 3 (the reply and `DeviceList` v+1) and the
§4.8 row "Node of a linking code" (PS-602); the ADR 0021 digest sentences of the ADR 0021 amendment row (PS-602).

## 9. Compliance with the card (PS-592)

- **Criterion 1.** `LinkingBundle` v1 layout with strict lengths and canonical identity key: 2.2. What is signed, the
  domain and the derived `account_id`: 2.3. QR and text payload and fingerprint with their strings: 2.4, 2.12, 2.14.
  Publish and fetch wire on `/pigeon/mailbox/1`: 2.5, 2.6. Provisioning plaintext layout (ADR 0001 §2.5): 2.8. Numeric
  values, each marked: section 7 (grace LV1, publish rate LV2, text size LV3, nonce LV4, bundle size LV5).
- **Criterion 2.** Signing-domain rows in ADR 0011 and ADR 0012: section 8. Threat rows for squatting (T1 to T3),
  replay (T5), wrong-node QR (T8) and fingerprint substitution (T9): section 3, and the threat model §2.11. The
  security-lead review (approved, round 2) and the user's decisions (2026-10-25) are recorded on the board.

## 10. References

- `docs/architecture/v1-design.md` §1, §3.1, §3.2, §3.4, §3.6.4, §4.2, §4.3, §4.5, §4.8
- ADR 0001 §2.1, §2.3 [A4] [A5], §2.5 [A1] [A2], §2.9, §3; ADR 0003; ADR 0005 W5; ADR 0011 §2.1 to §2.6; ADR 0012 §2.1,
  §2.2, §2.8; ADR 0013 §3.3 rows 3, 9, 13, 14, 16; ADR 0014 §2.4 to §2.7, §2.11, O3; ADR 0021 §2.3, §2.4, §2.5, §2.7,
  §2.12, §2.13; ADR 0022 §2.6
- Code: `crates/crypto/src/intro_read_proof.rs`, `intro_queue_key.rs`, `account.rs`, `address.rs`, `write_grant.rs`,
  `secret_payload.rs`, `bundle_wire.rs`, `device_bundle.rs`, `registration_id.rs`; `crates/core/src/envelope.rs`,
  `frame.rs`, `padding.rs`; `crates/proto/proto/mailbox_v1.proto`, `crates/proto/src/mailbox_v1/limits.rs`,
  `crates/proto/src/signing_domains.rs` and `signing_domains/adr_0011.rs`; `crates/node/src/intro/service.rs`,
  `service/housekeeping.rs`, `store.rs`
- Card PS-024 note of SDK-PS024 (2026-10-25), proposals D1 to D6; security-lead review SL-R3 of PS-592 (round 1)

## 11. Amendments

| Date | Card | Change |
|---|---|---|
| 2026-10-25 | PS-592 | ADR written from the proposals D1 to D6 of PS-024; status Proposed |
| 2026-10-25 | PS-592 (user decisions, relayed by the producer) | LV1 = 60 s, LV2 = 10 per hour with a burst of 5 per source prefix, LV8 = provisioning always padded to 256 KiB (an exception to PS-477 Q2), LV10 = 10 minutes, LV11 = option (a), linking only through the public network in v1: section 7 marks them confirmed by the user on 2026-10-25; 2.14 states (a) as decided with the caveats R7 and F-R2a; 2.8.1 and ADR 0011 §2.6 state the LV8 exception as decided |
| 2026-10-25 | PS-592 (fix-before-QA list of the security-lead approval, round 2) | 2.8.4 A8 and A9: the reply's grants are stored only after `DeviceList` v+1 was published; "free device id" defined as in ADR 0011 §2.6, merge list, points 2 and 4. 2.13: follow-ups F-R2a (private-only accounts under LV11 option (a)) and F-R2b (new device waiting for `DeviceList` v+1) |
| 2026-10-25 | PS-603 | 2.13 and 2.14: F-R2a points to ADR 0026 (Proposed; client-endpoint hints in the provisioning, option H chosen by the user on 2026-10-25). The amendments of 2.7, 2.8.2, 2.8.3 and 2.8.4 that ADR 0026 proposes are given as text in its section 9, for a docs card |
| 2026-10-25 | PS-592 (rework after security-lead review SL-R3, round 1) | F1: the provisioning goes to a verified linking target and ADR 0011 §2.6 is amended (2.8.1, section 8); LV8 named as an exception to Q2. F2: the step-3 reply designed in full (2.8.4, T19, LV10). F3: what the node learns corrected (2.11, R7, T8, T17) with a spec §4.8 row. F4: network and address choice with options, user decides (2.14, LV11). F5: the reserve-earmark residual (2.10, R8). F6: zeroize test bound to field types and the libsignal residual (2.1, R9). F7: amendments applied or given as text (section 8), "single use" (2.9), the witness field list (2.6.2). F8: N6 over every blob read and the grant accept checks (2.8.3). Info: unpad floor, publish before showing, restart, Kyber posture |
| 2026-10-27 | PS-616 (user decision 2026-10-26, ND1; producer rulings 2026-10-26, ND4 and ND5) | 2.14 "Refusals under (a)": a private network gate does not stop a client-endpoint linking request before the handler (the client endpoint admits any `PeerId`, ADR 0026 §1.2, ADR 0018 O8); the private-mode handler answers `DENIED` with no state, no nonce and no token. 2.6.1 steps 6, 10 and 11 and 2.6.6 are implemented as written (publish rate settings `--linking-publish-per-hour` 1 to 60 and `--linking-publish-burst` 1 to 20, at most the hourly rate; stored-`IdentityDoc` refusal; global cap `floor(linking_reserve_bytes / 262 144)`). ND4: step 10 is a publish-time check only: an `IdentityDoc` stored while a bundle is live does not drop the binding, which keeps answering for the temporary queue key until its expiry (at most 180 s); the custodian wins only for accounts stored at publish time (A26). ND5: the tracked publish buckets are bounded by the total of the request limiter (`--max-incoming-connections`, no new knob); at the bound the oldest bucket is dropped, so a source that rotates through that many prefixes gets a fresh burst per prefix (residual of PS-128) |
| 2026-10-28 | PS-680 | Status set to Accepted, citing the security-lead SL-R3 round-2 approval of PS-592 (2026-10-25) and the user decisions of 2026-10-25 (section 7). 2.6.5: one sentence records the best-effort `CloseLinking` of the new device at the end of the read grace (180 s; `DENIED` counts as done, a failure is ignored; still no close at the 120 s mark), from the PS-681 review. No other decision changed. The provisioning of 2.8.1 is implemented in `crates/crypto/src/session/linking` |
| 2026-10-28 | PS-701 (user decision 2026-10-28, security-lead text SL-FR2B) | F-R2b decided: new 2.8.5 "The new device after the reply" (the new device waits for a verified `DeviceList` that lists its permanent key until **12 minutes** after it accepted the provisioning, on a suspend-counting monotonic clock, fetching every 10 s; then it wipes everything and the user starts a new linking), value LV12 in section 7, residuals R10 (orphan class U registrations) and R11 (a listed key without a holder) in section 4, and the 2.13 F-R2b bullet is now "decided". The 2 minute margin over LV10 and the 10 s fetch interval are proposed values (proposed margin, revisit with the client request timeout; the spec has no client request-timeout value). The suspend-counting clock depends on PS-233 (suspend-counting `MonotonicClock`). Spec §3.2 step 4 gets the matching sentence. No other value changed. Alignment only, no new rule: the last paragraph of 2.8.3 names the verified listing of 2.8.5 among the conditions for writing to the store, and "R3" in 2.8.5 is named as the CB1 rule R3. Text added from SL-FR2B F2 (security-lead approved): 2.8.4 A9 starts no `DeviceList` publish and retries none after the LV10 deadline, and fetches the `DeviceList` before it drops the A8 grants when a sent publish request has no answer by that deadline |
| 2026-10-29 | PS-708 (approved by the security-lead review SL-PS708, round 2 after round 1, 2026-10-29) | The grants that did not fit the provisioning: new 2.8.6. (a) The batch is the payload of a first-message frame, version 1, `batch_version (1) \|\| grant_count (2) \|\| entries` in the entry encoding and strict order of 2.8.2, padded by the rule of PS-477 Q2 (LV14). (b) It is sealed on the first ordinary own-device session, which the existing device starts from the new device's bundle once that bundle verifies under `DeviceList` v+1 (option B3; B1 more messages on the temporary session, B2 a second one-shot session and B4 a request from the new device rejected with their costs). (c) The batches go into the new device's intro queue at the custodian that served its bundle, with `ReserveIntro` and `PutIntro` as they are (option C4); no mailbox of the new device is written, so none is tied to the account. C3 (`Put` into the new device's mailbox through a gateway) rejected in round 2: the clear sender header would tie that mailbox to the account and show the account's contact graph to its nodes for the mailbox's life; C5 (an overflow-only mailbox), C1 (an address in the reply) and C2 (a mailbox-location record) rejected with their costs. (d) Delivery D0 to D8: start after A9 returns the linked device, wait for the bundle, watch the `DeviceList` at every interval (D1a), seal every batch once, one ticket per blob, paced by two fetch intervals, the retry table; end at success, LV13 (17 minutes after E9, derived), a revoked key, cancel or restart; the custodian's "stored" is the only acknowledgement. The new device reads its intro queues every fetch interval while it expects grants, accepts a batch only from an active own device after decrypt-then-bind, confirms it after the store transaction, counts only the initiator's batches against `total_grant_count` in the record `linking.overflow.v1` (41 bytes, checked addition), uses the intro fallback of ADR 0021 §2.7 for a missing grant and accepts a late batch. 2.8.2: the provisioning always carries the existing device's own grants (the reply needs one), the rest is the longest prefix of the other grants, and only grants of networks the `IdentityDoc` lists are carried (requirements on the SDK, `plan_grants`, card PS-723). A9: the overflow goes to 2.8.6 instead of a `Put` inside the pending state. New rows T21 to T24, R14 to R16 (R12 and R13 reserved for card PS-714), LV13, LV14, section 6 item 15, a 2.11 row, three 2.13 bullets (SDK follow-up, PS-723, PS-313 tag). Spec §3.2 step 4 and §4.8 amended. ADR 0021 §2.5 item 1 and §2.11: transport words changed to the intro queue, with an amendment row (section 8). No other value changed |
| 2026-10-29 | PS-714 (approved by the security-lead review SL-PS714, 2026-10-29; rule D2(i) and findings F4 to F7 of review SL-PS697, the STALE fix of PS-697 and PS-715) | 2.8.4 A9: the failure rule. After an A9 publication that sent at least one request and ended without the offered key K listed, the next own `DeviceList` is signed above `max(kept, held, fetched)` over their join and revokes K; the kept list is neither discarded nor published again unchanged; K is recorded in the profile so the rule survives a restart; no signature without the user's gate; implemented by PS-710. Review SL-PS714 fixes: the scope is decided by whether a request left the device, never by the error variant, with the cases listed inside and outside; the record of K (a set written in the compare-and-swap of the keep, removed in the transaction that stores the A8 grants, on its own at `GrantsNotStored`, and once a kept list revokes K; canonical check on load; a crash after "applied" fails closed); R12 also names the standby shadow. A9 also says that `STALE` raises the version only to that of a verified served list (ADR 0014 §2.9). Notes F4 (publish success not read back; information only) and F5 (the `tokio` timeout does not count suspend; no request starts after LV10). Section 4: R12 (K listed while the grants were dropped; K without a holder after LV12) and R13 (any transport error at the publication ends the linking, fail closed). Section 7: LV15 = 3 signed versions per own publication, one value for `MAX_PUBLISH_ATTEMPTS` and the recovery's `MAX_LISTING_ATTEMPTS` (decided by the producer on 2026-10-29 within the spec, not derived; revisit with the client request timeout); the blank line that split LV13 and LV14 from the table is removed. ADR 0014 §2.4 and §2.9 amended (section 8). No other value changed |
| 2026-10-29 | PS-727 (approved by the security-lead review SL-PS727, round 2, 2026-10-29; gap found by TD-PS714, R12 opinion of review SL-PS714) | 2.8.4 A9: new paragraph "The recovery from the seed after a publication that may have reached a node". The recovery no longer removes its new profile after a refusal once a `DeviceList` request left the device (a flag, never the error variant); the profile keeps the kept list and its own key K′ and marks its listing unconfirmed in the compare-and-swap of the first keep; on the next start a gated operation fetches the served list and confirms the listing, lists K′ again above `max(kept, fetched)`, or revokes K′ above that version when only the kept list revokes K′ or another key carries its id (each `STALE` round decides again on the new join), and removes the profile only after a verified served list shows K′ revoked; giving up goes through the same revoking list. New residual R17 (a profile lost outside the app before its listing was confirmed). New paragraph "The window until that list" and the R12 row: a publication of its own that revokes K as soon as A9 fails is not part of v1 (decision on the opinion of SL-PS714); the gated "remove the unfinished device" action of card PS-729 instead. Header: the PS-714 amendment approved (SL-PS714, 2026-10-29). Section 8 and ADR 0014 §2.4, §2.9 and §8: pointers. Rework after review SL-PS727 round 1: removal only on a verified served revocation, the `STALE` rounds, the mark in the own-records record with a strict decode, no `DeviceIdentity` while the mark is set, the kept version in the floor of every later own list, the window before the next start in case 3 and R17. Implemented by card PS-710 after card PS-693 (producer decision 2026-10-29). No wire or signed byte, no primitive and no node behaviour changes; the profile gains the unconfirmed mark |
| 2026-10-29 | PS-732 (approved by the security-lead review SL-PS732, 2026-10-29; question of review SL-PS725) | 2.8.4 A1: the last sentence ("Without a pending state such a blob is dropped") is replaced by the rule the code follows (`ExistingDevice::route_inbox_blob`, `Receiver::poll`, `ProfileInbox::open_or_link`): a blob the linking handler takes never reaches the normal handler, also when it is dropped; without a pending state (LV10 timeout, restart or any other end) no blob is the linking handler's, the E7 memory is not asked, and a blob that names a temporary identity goes to the normal handler, which skips a `SignalMessage` (no session, the temporary record never entered the session store) and treats a `PreKeySignalMessage` as the session start of any unknown account. Kept as the rule, not changed in code: such a blob is treated as one from any unknown account, which anyone can make with a fresh key, and where this device provisioned that identity its holder already holds the seed. New residual R18 (a late reply is lost; availability only). A1 also states the scope of the ADR 0011 §2.6 linking bullet, whose sentence "never accepts a `PreKeySignalMessage` for that address" now names the pending-linking temporary record and the normal inbox while the linking is pending (after it ends, ordinary unknown-sender rules); the header Status line lists the amendment. No primitive, no request, no code change |
| 2026-10-29 | PS-722 | Status words only: the header and the amendment rows of cards PS-708, PS-714, PS-727 and PS-732 say that each amendment was approved by its security-lead review (SL-PS708 round 2, SL-PS714, SL-PS727 round 2, SL-PS732) and accepted with its card, instead of "proposed" or "waits for the security-lead review". The digest `internal/adr-digests/0025-device-linking-bundle.md` is updated for 2.8.6, A1, A9 and the recovery paragraph, R12 to R18, T21 to T24 and LV13 to LV15. Fixes of review SL-PS722: the header "Amends" bullet names the scope of the ADR 0011 §2.6 linking bullet (card PS-732), and section 8 gets the matching bullet for ADR 0011 §2.6. No rule or value changed |
| 2026-10-29 | PS-736 | Status words and a summary only: 2.13 F-R2a and the 2.14 caveat say that ADR 0026 is Accepted (security-lead approval, round 2, and the user's decision D1 = H with M as the fallback, both 2026-10-25) instead of Proposed, and state what it decides (trailer of client-endpoint hints in the provisioning, check E7a, N3 and N9, fallback M). They say what is not yet here: the exact text of ADR 0026 section 9 for 2.7, 2.8.2, 2.8.3, 2.8.4 and 2.14 (card PS-606) and the byte value of the public network id (card PS-605). No rule or value changed |
| 2026-10-30 | PS-712 (security-lead review SL-PS712, finding 3) | 2.8.1, new device: R3 runs before the confirmed reply (kind `0x01`) only. The refused reply (kind `0x02`) carries no key and no grant, so it runs no R3 and fetches no `DeviceList`; it is sealed against the `DeviceList` the provisioning carried. Wording only; the code did this since PS-712. No other value or rule changed |
| 2026-10-30 | PS-601 (node card; R8) | 2.6.1 steps 11 and 13, 2.6.6 (LV7 row), 2.10, 2.13, T20, R8, LV7: every live invitation earmarks 256 KiB of the linking reserve at publish; an invitation the reserve cannot hold (256 KiB not free of stored bytes and earmarks) is refused at step 11, and again at step 13 with the entry taken back; a queue is counted for the larger of its stored bytes and 256 KiB. `IntroService::earmark_linking_queue(&VerifiedLinkingBundle)` is new and binds nothing; the signature of `open_linking_queue` (2.6.2) is unchanged. Memory only, nothing on disk or in a log; the earmark goes with the invitation. |
| 2026-10-30 | PS-606 (applies ADR 0026 section 9, Accepted; reviews SL-PS594 F3 and SL-PS026Q; follow-up of card PS-710) | ADR 0026 section 9 option H, exact text: 2.7 gets E7a (the linking can finish, before E8); 2.8.2 gets the trailer of client-endpoint hints after the entry table and the payload length `87 + sum of entry lengths + trailer length`; 2.8.3 N3 also parses the trailer and a new step N9 reaches the account's networks through it (up to two distinct nodes per network, class N to the first and class U to the second); 2.8.4 sends the reply on a network that the new device reached; the 2.14 bullet on private-only accounts is replaced by "Private networks are reached through hints (ADR 0026)". The 2.13 F-R2a bullet says the text is applied; the byte value of the public network id stays open (card PS-605). The old 2.14 bullet that section 9 quotes ("follow-up F-R2a, 2.13") had been reworded by PS-736, so the whole current bullet is replaced. 2.6.1: a refused publish costs at most three canonical-key (torsion) checks plus three `XEdDSA` verifications. 2.6.2 and 2.13: `VerifiedLinkingBundle::verify` is staged (`parse`, `check_keys`, `CanonicalLinkingBundle::verify`), so the node runs steps 9 to 11 before step 12 (the code did this since PS-594). The paragraph "Residuals R12 and R13" states the built state of PS-710 (offered-key record, next list above `max(kept, held, fetched)`). New paragraph in 2.8.4 "Recovery needs a `DeviceList` and takes its device id from the join" (A9 applied to recovery; spec §3.5 and the decision log). 2.8.2 "Room" and "Which entries the message takes": the trailer comes out of the room (about 172 000 bytes remain for grants at the worst case, under 1 % lost at the typical case, figures of ADR 0026 §4.2; the 82 497-byte trailer maximum is the figure of ADR 0026 §4.2); the 190 000-byte bound is kept as the room that entries and trailer share, and the own grants still fit. Spec §3.2 step 1: the private-network refusal now reads as ADR 0025 2.14 "Refusals under (a)" (PS-616). No other value changed |
| 2026-10-31 | PS-815 (AUD-NOD M4) | Reverses the ND5 eviction recorded on 2026-10-27: the tracked publish buckets stay bounded by `--max-incoming-connections`, but at the bound a new source prefix is refused with `QUOTA_EXCEEDED` (after the buckets that are full again were dropped) instead of evicting the oldest bucket, because eviction let an attacker that rotates prefixes reset a victim's limit. The residual of PS-128 is gone; the cost is the lockout of new prefixes counted in T4 and R2 |
| 2026-10-31 | PS-700 | 2.8.3 N6: a capped `ReadIntro` answer (64 blobs or 1 MiB) is paged by confirming every processed blob, including the blobs dropped at N1 to N5, and an answer is full at 64 blobs or at more than 768 KiB of blob bytes; N6 accepts only after a not-full answer, which closes the escape of a count-only rule above a 1 GiB quota. The confirm is a read-side deletion under the temporary device key, not an acceptance; the one-account rule and the treatment of junk are unchanged. The confirm does not exist yet: the wire changes (blob names in `ReadIntroResponse`, a signed confirm of the temporary queue) come with card PS-827, and the SDK reader with PS-828. R2 gets the queue-full residual with its cost (one source prefix, 4 tickets at the default quota), accepted pending user sign-off, cross-referenced to R8. No primitive or node value changed. |
| 2026-10-31 | PS-827 (node; security-lead reviews the construction) | 2.1 (the temporary device key signs the confirm, `TemporaryIdentity::sign_linking_confirm`), 2.5, new 2.6.8, 2.8.3 N6 "The confirm", 2.12: `ReadIntroResponse` carries one 32-byte name per blob, `SHA-256(blob)` (not the store's row id, whose gaps would count other writers); new `ConfirmLinkingIntro` (request 11, response 13, cap 2 992 bytes) deletes named blobs of the temporary queue under an `XEdDSA` proof by the temporary device key over `pigeon.linking-confirm.v1 \|\| u8 len(node_peer_id) \|\| node_peer_id \|\| queue_key \|\| nonce \|\| u8 n \|\| names`, 1 to 64 names strictly ascending; the nonce is an `INTRO_READ` challenge (ADR 0021 §2.4); constant-work verify against the stand-in key for an unbound queue (SL-PS584 F3); `DENIED` and nothing deleted after close or expiry. New registry row `pigeon.linking-confirm.v1` (ADR 0001 [A29]) |
| 2026-10-31 | PS-828 (SDK; security-lead reviews) | 2.8.3 N6 "Paging a capped answer": the SDK reader of the confirm is built. The positional skip is replaced by the set of `SHA-256` names the reader handed to the checks; the reader names each blob itself and drops the names of a `ReadIntroResponse`; a full answer is `MAX_GET_BLOBS` blobs or more than 768 KiB of blob bytes, computed over the whole answer; the reader confirms every judged blob while the invitation stays open and accepts only after a not-full answer; the "until both land" text of the count-only rule is removed. New bullet "The existing device retries a put refused as full" (the retry itself is the user's decision of 2026-10-31, R2 option B; its values, a wait of two fetch intervals and an end at the delivery grace, were decided by the producer on 2026-10-31; round 2 adds the enforced `MAX_PUT_ATTEMPTS` of nine and the removed-state check after every wait): E9 retries `QUOTA_EXCEEDED` with the same sealed bytes and a new ticket. R2 row: the retry is built, the bound has its test. No primitive, request or node value changed. |
| 2026-11-05 | PS-738 (sdk-engineer; security-lead holder SL-HOLD-PS738) | 2.8.4 A9, recovery paragraph, point 2 case 4: the recovery uses the record `publication.pending.v1` of the linked device (2.8.5, card PS-817) for its own bundle and batch. The signed bytes and the peer id and address of the node the batch is signed for are kept before the keys and before the first request, and a resume sends those bytes again (ADR 0014 §2.6 rules 1 and 3, §2.9: the node answers a repeat as already applied); it signs nothing, a publication signed for another node is refused, and `recover --resume` (CLI) is the call. No wire, stored or signed byte of the protocol and no node behaviour changes |
| 2026-11-07 | PS-1053 (technical-director TD-PS1053; TD-PS1034 follow-up) | Every citation of a numbered point of ADR 0011 §2.6 names its list (merge list). No rule, value or wire text changes |
| 2026-11-07 | PS-516 (carries PS-820 and SL-PS820 F1, F2; R2 signed by the user 2026-11-07) | R2 rewritten for the per-(prefix, queue) sub-cap and the unknown-source share of ADR 0021 2.7: the queue cap is `max(budget / 64, 1 MiB)`, so the smallest budget has the 1 MiB queue too (the old "1 ticket at the smallest budget" is gone); an observer behind the existing device's own prefix blocks the provisioning with one ticket and one blob in the same queue (F1, LOW, queue path; it took 4 tickets from one prefix before PS-820; `Q` tickets at a quota of `Q` GiB), or through the node-wide share with unconfirmed junk in any other queue (F1, LOW, share path: 1 ticket at the smallest budget, about 4 over 4 queues at the default; the PS-828 retry does not heal it and it lasts until expiry or another node); from another prefix it takes 4 prefixes at every quota; after a restart a prefix's share is 256 KiB while the restored bytes last (F2, INFO: another unconfirmed blob in any queue of the node). The pinning test of R2 is `the_r2_bound_a_prefix_holds_a_quarter_of_the_queue_so_one_observer_blob_blocks_the_prefix` (it replaces `the_r2_bound_four_tickets_from_one_prefix_fill_the_default_queue_so_the_provisioning_is_refused`, deleted by PS-820). R8 notes that a restart raises the prefixes needed to fill the reserve from 4 to 16. 2.8.3 N6 and the queue-full paragraph name the new cost. No wire change, no new setting, no rule change |
| 2026-11-07 | PS-972 (sdk-engineer; ruling SL-ASK-F06S3 option A, holder SL-HOLD-PS972; spec §3.2 step 3 clarified by the producer 2026-11-06) | The value of step 3 is defined on each side. 2.4 defines the **account number**: the check-code function applied to the provisioned account, not to the temporary account (the step-1 and step-2 check code, which both devices derive from the same bundle and which says nothing about what was provisioned). 2.8.3 N8 and 2.8.4 "When the new device sends it": the new device shows the account number of the accepted provisioning (`CheckCode::of` the `AccountId` of the sender N5 bound to the seed), the existing device shows the account number of its own account only while its linking is pending; neither reads the temporary identity; both honest-node and late-put cases of R6 are stated; 2.8.4 also records, as a security-lead pick (the safest option), that the refusal of kind `0x02` goes to the reply node the caller names and never to an address from the unconfirmed provisioning, and that it is the only outbound request after the acceptance and before the confirmation (the threat model said that nonce, seed and one-account checks refuse an observer and that nothing is dialled before the confirmation; both were wrong, `docs/security/threat-model.md` 2.11 is corrected). A6, T12, R6, the PS-024 line of 2.13 and LV10 follow. The implemented value before this card was the check code of the temporary account on both sides, so T12 and R6 caught nothing (finding of SL-ASK-F06S3, HIGH); the card fixes `NewDeviceLinking::account_number` (renamed from `safety_number`) and adds `PendingLinking::account_number`. No primitive, no request, no wire change, no new value |
| 2026-11-07 | PS-1028 (technical-director TD-PS1028; user decision 2026-11-07) | **Rewrite: the body states only the decision in force (documentation; no rule, wire, stored or signed value changes).** Removed from the body: the inline amendment marks and card trail (header Status and Amends line, 2.1, 2.5, 2.6.3, 2.6.6, 2.6.8, 2.8.2, 2.8.3 N6, 2.8.4 A9 and the recovery paragraph, 2.8.6, 2.12, 2.13, T4, R17, section 8); the header history (Proposed, rework after SL-R3 round 1 with 1 HIGH, 3 MEDIUM and 4 LOW findings, and the five amendment approvals, now one sentence naming SL-PS708 round 2, SL-PS714, SL-PS727 round 2, SL-PS732 and SL-PS972-REV; the header said the PS-972 amendment awaited its review, the board approve of SL-PS972-REV is 2026-11-07); "The count-only rule of the first version is gone" (2.8.3, PS-828); "The code today removes that profile" (2.8.4 recovery paragraph: the recovery keeps its profile, built by PS-693 and PS-710, so the sentence is now the reason for the Decision); the card order of "Consequences for the implementing cards" (PS-710 after PS-693, PS-693 criteria 3 and 4, its reviewer; the requirement list stays as "What the recovery implements"); "reversed 2026-10-31" (T4, PS-815 row); "this card fixes", "to be fixed by the linking card" and "recovery amendment" (1.1, R17). Section 8 states each applied text in the present: the ADR 0011 §2.2 row is in the table (PS-594), the two ADR 0014 pointers (PS-714, PS-727) are merged, and the drafts of "Not applied here" with `<constant of PS-594>` are replaced by a list of what PS-594, PS-602 and PS-827 applied. Kept byte for byte: section 7, R2 (signed by the user 2026-11-07), the user-decision 2026-10-24 (Q10) row of 2.6.6 and the 1.1 mark, the user-confirmed LV8 text of 2.8.1, option (a) of 2.14, the user-decision bullets of 2.8.3 (queue-full residual 2026-11-07, put retry 2026-10-31), every log row above. History in git 979b50e |
| 2026-11-07 | PS-1028 (SL-PS1029-RULE and SL-PS1029-REV, note and approve on PS-1029; ADR 0026 §4.2 "Version") | The version byte of the provisioning payload is aligned with ADR 0026 §4.2 "Version": 2.8.2 (the intro and the offset 0 row), 2.8.3 N3 and the 2.13 F-R2a code-status clause say `provisioning_version` `0x02` and that any other value, `0x01` included, is refused; the shipped SDK writes and reads `0x01` without the trailer until card PS-608 moves it. 2.13 F-R2a says that ADR 0026 section 9 "gave" the text (git 79d8b74). `reply_version` and `batch_version` stay `0x01` (their layouts are unchanged) |
| 2026-11-07 | SL-RULE-PS1028 | Ruling SL-RULE-PS1028 K1: 2.8.6 C4 costs (2) and (4), D6, D7: the bytes limits are those of ADR 0021 2.7 and R2 (queue cap `max(budget / 64, 1 MiB)`, prefix sub-cap 1/d, share `max(budget / 64, 256 KiB)`); the existing device's prefix holds one 256 KiB blob of the new device's queue at the floor and at 1 GiB; a waiting batch no longer shuts strangers out; filling the queue takes 4 prefixes. The old `max(budget / 64, 256 KiB)` per-queue figure predated PS-820. Pacing, capacity and rules unchanged. |
| 2026-11-07 | SL-RULE-PS1028 | Ruling SL-RULE-PS1028 K2: 2.10 fourth bullet, 2.6.6 Writers row, T13: point to R2 and R8 (one prefix cannot fill the temporary queue, 4 prefixes or one ticket from the existing device's prefix block the provisioning; the earmark leaves a refusal at publish, 16 prefixes after a restart). No rule change. |
| 2026-11-07 | SL-RULE-PS1028 | Ruling SL-RULE-PS1028 K3: 2.11 node of the code: 'the safety number' leaves the Does-not-learn cell; the node can compute the check code and the account number from the AccountIds it holds; they are not secrets (2.4, R6; threat model 2.11 already said so). |
| 2026-11-07 | SL-RULE-PS1028 | Ruling SL-RULE-PS1028 K4: R1 and 2.8.3 N6 name the step-3 value the account number (2.4, spec 3.2 step 3); identifiers named safety_number stay. |
| 2026-11-07 | SL-RULE-PS1028 | Ruling SL-RULE-PS1028 K5: 2.12 counts four strings (PS-827 added the confirm) and names the list of each; the PS-594 same-change instruction is history. |
| 2026-11-07 | SL-RULE-PS1028 | Ruling SL-RULE-PS1028 K6: 2.6.3 and section 8 drop 'proposed' and 'pending' for LV1 and LV8, confirmed by the user 2026-10-25 (section 7). |
| 2026-11-07 | SL-RULE-PS1028 | Ruling SL-RULE-PS1028 K7: 2.6.6 publish-rate source drops 'proposal;'; the user's mark of 2026-10-25 kept verbatim (LV2). |
| 2026-11-07 | SL-RULE-PS1028 | Ruling SL-RULE-PS1028 K8: header states the PS-972 amendment approved (SL-PS972-REV, 2026-11-07, board approve), accepted with that card. |
| 2026-11-07 | SL-RULE-PS1028 | Ruling SL-RULE-PS1028 K9: section 8 lists the texts PS-594, PS-602 and PS-827 applied, in past tense; the quoted drafts are dropped (the applied text lives in ADR 0001, spec 3.2 and 4.8, the ADR 0021 digest). |
| 2026-11-07 | SL-RULE-PS1028 | Ruling SL-RULE-PS1028 K10: 2.10 R8 bullet: the four prefixes spread their 1 MiB shares over each other's temporary queues, since a prefix holds at most 256 KiB of one queue (ADR 0021 2.7 sub-cap) and has 2 live bundles; the count of four is unchanged. |
| 2026-11-08 | PS-1099 (technical-director TD-PS1099; SL-PS1092-REV FU1) | Sealed sender placement: 1.1 (clear envelope header), 2.8.6 C3 (rejected option), 2.11 (what each actor learns, the spec §4.8 row to apply) and R7 name the adapted sealed sender of milestone M4 (card PS-1081; spec §1, decision-log row of 2026-11-08) instead of Phase 2. The verdicts (C3 rejected, R7 not protected in v1) are unchanged; own-device sync stays Phase 2. No rule, value or wire change |
| 2026-11-11 | PS-962 (sdk-engineer; security-lead holder SL-HOLD-PS962) | 2.8.4 A9, recovery paragraph, point 2 case 4: a resend that a node answers `STALE` after a purge is signed again at `max(own, reported) + 1` inside `own + 1 024` (the bundle and a new batch of new one-time keys, ADR 0014 §2.6 rule (b), once per message), by the one module the linking tail (2.8.5) and `activate`, `finish` and `resume` share; every other refusal still signs nothing. The publication kept for a node that never returns stays open (card PS-1097). No wire, stored-by-node or signed layout and no node behaviour changes |
| 2026-11-11 | PS-951 (crypto-engineer CE-PS951; holder SL-HOLD-PS951, addendum 1 A2) | 2.8.4: the reply is padded in the plain ratchet layout, padding version 2 of ADR 0011 §2.6 (11 fresh bytes in its first block, header written by `padding::ratchet_header`); 2.8.1 and 2.8.6: the padding functions are named `pad_session_start` and `pad_ratchet` (`pad` is removed); the provisioning and the batches keep the session-starting layout, padding version 1, unchanged |
