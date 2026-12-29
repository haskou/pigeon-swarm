// SPDX-License-Identifier: AGPL-3.0-only
//! The lists of every registered `pigeon.` string, by kind and by signing key,
//! and the rules they keep (ADR 0001 section 2.3.1, tags A4 and A5): no two
//! signing domains are prefix-related or equal, no identity-key domain starts
//! with a libsignal key type byte, no node-key domain meets a libp2p signing
//! context, and every string has the form of its kind.
//!
//! The list of a key kind is typed with it, so a domain cannot stand in the
//! list of another key; only the node key has no type yet.

use crate::challenge::{GET_PROOF_DOMAIN, REGISTER_PROOF_DOMAIN};
use crate::directory::{DEVICE_BUNDLE_DOMAIN, PREKEY_BATCH_DOMAIN};
use crate::handle_entry::{HANDLE_ENTRY_DOMAIN, HANDLE_INDEX_KEY_PREFIX, HANDLE_NAME_KEY_PREFIX};
use crate::identity_records::{
    DEVICE_LIST_DOMAIN, IDENTITY_DOC_DOMAIN, PROFILE_DOMAIN, RETIRED_DEVICE_LIST_DOMAIN,
    RETIRED_IDENTITY_DOC_DOMAIN, RETIRED_PROFILE_DOMAIN,
};
use crate::mailbox_v1::{
    INTRO_CONFIRM_DOMAIN, INTRO_NOTIFY_DOMAIN, INTRO_READ_DOMAIN, LINKING_BUNDLE_DOMAIN,
    LINKING_CLOSE_DOMAIN, LINKING_CONFIRM_DOMAIN, MAILBOX_CONFIRM_DOMAIN, MAILBOX_KEYS_DOMAIN,
    MAILBOX_NOTIFY_DOMAIN, MAILBOX_PUT_DOMAIN, MAILBOX_READ_DOMAIN,
};
use crate::network_access::NETWORK_ACCESS_DOMAIN;
use crate::session_binding::SESSION_BINDING_DOMAIN;
use crate::signing_domain::{DeviceAuth, Identity, MailboxKey, MailboxWriteKey, SigningDomain};

/// Every domain prefix signed with the device auth key. Adding a signing domain
/// is one line here, naming the `pigeon-proto` constant that the message
/// builder uses, plus one row in the registry table (ADR 0001 §2.3.1). [A14]
/// The third and fourth are the static part of a device bundle and a batch of
/// one-time prekeys (ADR 0014 §2.6), defined in `crate::directory`. [A20] The
/// fifth is the CB1 session binding (ADR 0011 §2.6), defined in
/// `crate::session_binding`. [A21] The first two are retired (ADR 0021 §2.10):
/// they stay registered because old signatures exist, and nothing signs them
/// any more (removed the last message builders, in `crate::challenge`). The
/// sixth is the intro-queue read proof (ADR 0021 §2.7), defined in
/// `crate::mailbox_v1`. The seventh is the close proof of a device-linking
/// invitation, signed by the temporary device key (ADR 0025 §2.6.5). [A29] The
/// eighth is the confirm of the temporary intro queue, signed by the same key
/// (ADR 0025 §2.8.3). [A32] The ninth is the confirm of a device's own intro
/// queue, signed by its device auth key and bound to one node (ADR 0021 §2.7,
/// §2.10). The tenth is the subscribe proof of `/pigeon/intro-notify/1` (ADR
/// 0036 rule 3), defined in `crate::mailbox_v1`. The eleventh is the proof of an
/// account on a connection (ADR 0039 section 2.1), defined in
/// `crate::network_access`.
const DEVICE_AUTH_SIGNING_DOMAINS: &[SigningDomain<DeviceAuth>] = &[
    GET_PROOF_DOMAIN,
    REGISTER_PROOF_DOMAIN,
    DEVICE_BUNDLE_DOMAIN,
    PREKEY_BATCH_DOMAIN,
    SESSION_BINDING_DOMAIN,
    INTRO_READ_DOMAIN,
    LINKING_CLOSE_DOMAIN,
    LINKING_CONFIRM_DOMAIN,
    INTRO_CONFIRM_DOMAIN,
    INTRO_NOTIFY_DOMAIN,
    NETWORK_ACCESS_DOMAIN,
];

/// [A21] Every domain prefix signed with a mailbox key `MK` (a per-mailbox
/// libsignal key pair, never the device auth key; ADR 0021 §2.1): the
/// registration record (§2.3), the read proof (§2.4), [A32], the mailbox
/// confirm (§2.8, §2.10) and the subscribe proof of `/pigeon/mailbox-notify/1`
/// (ADR 0036 rule 3). All are defined in `mailbox_v1/domains.rs`.
const MAILBOX_KEY_SIGNING_DOMAINS: &[SigningDomain<MailboxKey>] = &[
    MAILBOX_KEYS_DOMAIN,
    MAILBOX_READ_DOMAIN,
    MAILBOX_CONFIRM_DOMAIN,
    MAILBOX_NOTIFY_DOMAIN,
];

/// [A21] Every domain prefix signed with a mailbox write key `WK` (ADR 0021
/// §2.1): the write proof of `Put` (§2.5), defined in
/// `mailbox_v1/domains.rs`.
const MAILBOX_WRITE_KEY_SIGNING_DOMAINS: &[SigningDomain<MailboxWriteKey>] = &[MAILBOX_PUT_DOMAIN];

/// Every domain prefix signed with the account identity key (spec §3.13.10
/// [A5]). The identity key is a different key from every device auth key
/// (`crates/crypto/src/device_auth.rs`), so a signature by one never verifies
/// under the other; the domains are still kept prefix-free against the device
/// auth domains, because it costs nothing and holds if keys are ever shared.
/// One domain per record the identity key signs (ADR 0011 §2.2). A record that
/// `pigeon-proto` does not define yet (the governance log, the MLS binding
/// certificate, the account seal) is written out here, and its line names the
/// constant once it is defined. `HandleEntry` is defined in
/// `crate::handle_entry`; `IdentityDoc`, `DeviceList` and `Profile` in
/// `crate::identity_records`; the linking bundle,
/// signed by the temporary identity key of a device-linking invitation (ADR
/// 0025 §2.3), in `crate::mailbox_v1`. \[A34\] The three retired `.v1` domains
/// of the first identity-record layout stay registered, never signed again.
pub(super) const IDENTITY_KEY_SIGNING_DOMAINS: &[SigningDomain<Identity>] = &[
    HANDLE_ENTRY_DOMAIN,
    IDENTITY_DOC_DOMAIN,
    DEVICE_LIST_DOMAIN,
    PROFILE_DOMAIN,
    RETIRED_IDENTITY_DOC_DOMAIN,
    RETIRED_DEVICE_LIST_DOMAIN,
    RETIRED_PROFILE_DOMAIN,
    SigningDomain::new(b"pigeon.governance-op.v1"),
    SigningDomain::new(b"pigeon.mls-binding.v1"),
    LINKING_BUNDLE_DOMAIN,
    SigningDomain::new(b"pigeon.account-seal.v1"),
];

/// [A19] Every domain prefix signed with a node's per-network libp2p identity
/// key (Ed25519, the key behind its `PeerId` in that network, ADR 0003 §3.1).
/// That key also signs the libp2p handshakes and envelopes listed in
/// [`LIBP2P_SIGNING_CONTEXTS`], so a domain here must not be prefix-related to
/// any of them. The sealed rendezvous record's envelope (ADR 0010 §2.3) is
/// written out until `pigeon-proto` defines it.
const NODE_KEY_SIGNING_DOMAINS: &[&[u8]] = &[b"pigeon.rendezvous-envelope.v1"];

/// [A19] The fixed prefix of every message libp2p signs with a node identity
/// key, at the pinned versions: the Noise static-key payload (Pigeon runs no
/// Noise; listed because the libp2p specification gives the same key this
/// context), the TLS certificate extension (`libp2p-tls` 0.7.0 `certificate.rs`,
/// `P2P_SIGNING_PREFIX`), and the signed envelopes, whose signed bytes start
/// with the varint length of the domain and the domain (`libp2p-core` 0.44.0
/// `signed_envelope.rs`, `signature_payload`): the peer record and its legacy
/// domain (`peer_record.rs`) and the circuit relay v2 reservation voucher
/// (`libp2p-relay-rsvp`, relay specification; not yet in `Cargo.lock`, listed
/// because spec §4.3 runs circuit relay v2).
const LIBP2P_SIGNING_CONTEXTS: &[&[u8]] = &[
    b"noise-libp2p-static-key:",
    b"libp2p-tls-handshake:",
    b"\x12libp2p-peer-record",
    b"\x14libp2p-routing-state",
    b"\x11libp2p-relay-rsvp",
];

/// The `pigeon.` strings that are not signing domains, each with its kind: the
/// HKDF infos, hash prefixes, hash-to-curve DSTs, hardware inputs and AEAD
/// associated data of the table of ADR 0001 section 2.3.1, whose "Defined in"
/// column names the crate and constant of each. Most are defined in crates this
/// one cannot depend on, so they are written out here, and the scan proves that
/// each one still exists in the code.
const OTHER_PIGEON_STRINGS: &[(&[u8], Kind)] = &[
    (b"pigeon.identity.v1", Kind::HkdfInfo),
    // Spec §3.13.2: the seed ξ of the ML-DSA-87 identity key.
    (b"pigeon.identity-pq.v2", Kind::HkdfInfo),
    // [A12] Withdrawn with the ML-DSA-65 identity key (spec §3.13.2): stays
    // registered so no other purpose takes the name; never derived again.
    (b"pigeon.identity-pq.v1", Kind::HkdfInfo),
    (b"pigeon.history.v1", Kind::HkdfInfo),
    // ADR 0019 section 2.3 (F1): the per-object key of encrypted history.
    (b"pigeon.history.object-key.v1", Kind::HkdfInfo),
    // Spec §3.13.7: the `AccountId`, committing to both identity keys, and the
    // hash of the ML-DSA-87 identity key it commits to.
    (b"pigeon.account-id.v2", Kind::HashPrefix),
    (b"pigeon.identity-pq-key-hash.v1", Kind::HashPrefix),
    // Spec §3.13.7: the classical-only formula, kept only for the linking
    // temporary id (ADR 0025), never for an `AccountId`.
    (b"pigeon.account-id.v1", Kind::HashPrefix),
    // [A13] ADR 0011 section 2.6, decision S2: the device part of a
    // libsignal address name.
    (b"pigeon.device-address.v1", Kind::HashPrefix),
    // [A28] spec §3.13.8: the short fingerprint of a device key,
    // shown on the Devices rows and in the own-device notices.
    (b"pigeon.device-fingerprint.v1", Kind::HashPrefix),
    // ADR 0021 section 2.3.1: the stored form of a single-use admission token.
    (b"pigeon.admission-token.v1", Kind::HashPrefix),
    (HANDLE_INDEX_KEY_PREFIX, Kind::HashPrefix),
    (HANDLE_NAME_KEY_PREFIX, Kind::HashPrefix),
    // [A14] The swarm keys of the identity records and of the device bundle
    // (ADR 0014 section 2.3).
    (b"pigeon.identity-doc-key.v1", Kind::HashPrefix),
    (b"pigeon.device-list-key.v1", Kind::HashPrefix),
    (b"pigeon.profile-key.v1", Kind::HashPrefix),
    (b"pigeon.device-bundle-key.v1", Kind::HashPrefix),
    (b"pigeon.unlock.v1", Kind::HkdfInfo),
    (b"pigeon.unlock.nopw.v1", Kind::HkdfInfo),
    (b"pigeon.unlock.pwonly.v1", Kind::HkdfInfo),
    // Withdrawn with its peer point below: the factor kind 0x01, a P-256 key alone.
    (b"pigeon.factor.macos-se.v1", Kind::HkdfInfo),
    (b"pigeon.factor.macos-se-hybrid.v1", Kind::HkdfInfo),
    // ADR 0008 section 2.10: the check of the locator of that kind, which finds
    // damage and proves no origin.
    (
        b"pigeon.factor-macos-se-hybrid-locator.v1",
        Kind::HashPrefix,
    ),
    (b"pigeon.factor.windows-tpm.v1", Kind::HkdfInfo),
    (b"pigeon.factor.windows-tpm-rsa.v1", Kind::HkdfInfo),
    (b"pigeon.factor.linux-tpm.v1", Kind::HkdfInfo),
    (b"pigeon.factor.os-keychain.v1", Kind::HkdfInfo),
    (b"pigeon.factor.macos-se.peer.v1", Kind::HashToCurveDst),
    (
        b"pigeon.factor.macos-se-hybrid.peer.v1",
        Kind::HashToCurveDst,
    ),
    (b"pigeon.factor.windows-tpm.peer.v1", Kind::HashToCurveDst),
    (b"pigeon.factor.linux-tpm.input.v1", Kind::HardwareInput),
    (
        b"pigeon.factor.windows-tpm-rsa.input.v1",
        Kind::HardwareInput,
    ),
    (b"pigeon.store.sqlcipher.v1", Kind::AeadAssociatedData),
    // [A17] The AAD label of the wrapped device auth key.
    (b"pigeon.store.device-auth-key.v1", Kind::AeadAssociatedData),
    // [A18] The AAD label of the sealed private prekeys.
    (b"pigeon.store.private-prekeys.v1", Kind::AeadAssociatedData),
    // [A23] The AAD labels of the sealed mailbox key and write key.
    (b"pigeon.store.mailbox-key.v1", Kind::AeadAssociatedData),
    (
        b"pigeon.store.mailbox-write-key.v1",
        Kind::AeadAssociatedData,
    ),
    // [A30] The AAD label of a received write key sealed under the root key:
    // its own kind, so a received record never opens as an own key.
    (
        b"pigeon.store.received-write-key.v1",
        Kind::AeadAssociatedData,
    ),
    // [A27] The AAD label of the sealed seed.
    (b"pigeon.store.seed.v1", Kind::AeadAssociatedData),
    // ADR 0031 section 5.2: the AAD label of a sealed node key file, under the
    // operator key (`pigeon-crypto` `node_keys/file.rs`).
    (b"pigeon.node.sealed-key.v1", Kind::AeadAssociatedData),
    // [A10] The hedged-randomness infos of ADR 0013 section 3.3.
    (b"pigeon.random.root-key.v1", Kind::HkdfInfo),
    (b"pigeon.random.hedge-key.v1", Kind::HkdfInfo),
    (b"pigeon.random.wrap-salt.v1", Kind::HkdfInfo),
    (b"pigeon.random.wrap-nonce.v1", Kind::HkdfInfo),
    (b"pigeon.random.database-key.v1", Kind::HkdfInfo),
    (b"pigeon.random.database-key-nonce.v1", Kind::HkdfInfo),
    (b"pigeon.random.device-auth-key.v1", Kind::HkdfInfo),
    // [A21] Withdrawn by ADR 0021 §2.9 (the id is derived, not drawn): stays
    // registered so no other purpose takes the name; never defined in code.
    (b"pigeon.random.mailbox-id.v1", Kind::HkdfInfo),
    // [A21] ADR 0021 §2.9 (ADR 0013 rows 26 and 27): the hedged mailbox key
    // and write key.
    (b"pigeon.random.mailbox-key.v1", Kind::HkdfInfo),
    (b"pigeon.random.mailbox-write-key.v1", Kind::HkdfInfo),
    // [A23] The hedged AES-GCM nonces of the sealed mailbox key and write key
    // (ADR 0013 row 28).
    (b"pigeon.random.mailbox-key-nonce.v1", Kind::HkdfInfo),
    (b"pigeon.random.mailbox-write-key-nonce.v1", Kind::HkdfInfo),
    // [A30] ADR 0013 row 30: the hedged AES-GCM nonce of a sealed received write
    // key.
    (b"pigeon.random.received-write-key-nonce.v1", Kind::HkdfInfo),
    // ADR 0031 section 6.2 (ADR 0013 rows 11 and 37 to 40): the node hedge
    // key, the operator hedge key, the nonce of a sealed node key file, the node
    // secret and the node identity seed (`pigeon-crypto-primitives`
    // `node_keys.rs`).
    (b"pigeon.random.node-hedge-key.v1", Kind::HkdfInfo),
    (b"pigeon.random.operator-hedge-key.v1", Kind::HkdfInfo),
    (b"pigeon.random.node-file-nonce.v1", Kind::HkdfInfo),
    (b"pigeon.random.node-secret.v1", Kind::HkdfInfo),
    (b"pigeon.random.node-identity-key.v1", Kind::HkdfInfo),
    (b"pigeon.random.os-keychain-value.v1", Kind::HkdfInfo),
    (b"pigeon.random.challenge-nonce.v1", Kind::HkdfInfo),
    // ADR 0013 row 45: the admission token, OS only until the node hedge key
    // exists (`pigeon-crypto` `admission_token.rs`).
    (b"pigeon.random.admission-token.v1", Kind::HkdfInfo),
    // ADR 0019 section 2.4 (F1): the id of an encrypted history object.
    (b"pigeon.random.history-object-id.v1", Kind::HkdfInfo),
    // [A17] ADR 0013 row 23: the hedged wrap nonce of the device auth key.
    (b"pigeon.random.device-auth-key-nonce.v1", Kind::HkdfInfo),
    // [A18] ADR 0013 row 24: the hedged seal nonce of the private prekeys.
    (b"pigeon.random.private-prekeys-nonce.v1", Kind::HkdfInfo),
    // [A27] ADR 0013 row 29: the hedged seal nonce of the sealed seed.
    (b"pigeon.random.seed-nonce.v1", Kind::HkdfInfo),
    // [A10] ADR 0013 rows 32 to 34: the hedged uniform draws of the rotation
    // delay (spec §4.5.7) and of the own-list re-check interval and node (ADR
    // 0027 O1), one domain per `UniformUse` (`pigeon-crypto` `random/uniform.rs`).
    (b"pigeon.random.rotation-delay.v1", Kind::HkdfInfo),
    (b"pigeon.random.recheck-interval.v1", Kind::HkdfInfo),
    (b"pigeon.random.recheck-node.v1", Kind::HkdfInfo),
    // ADR 0013 row 36: the hedged uniform draw of the jitter of the wait before
    // a queued copy is sent again (`UniformUse::OutboxRetryJitter`).
    (b"pigeon.random.outbox-retry-jitter.v1", Kind::HkdfInfo),
    // [A19] ADR 0010 section 2.3: the per-epoch name, seal and
    // nonce keys of the sealed rendezvous record, and its hedged nonce (ADR
    // 0013 row 25). [A21] ADR 0021 §2.1 and §2.7: the mailbox id and the
    // intro queue key.
    (b"pigeon.mailbox-id.v1", Kind::HashPrefix),
    (b"pigeon.intro-queue-key.v1", Kind::HashPrefix),
    // ADR 0034 section 2.3: the hash label of the proof of work in the `PeerId`
    // of a node (`pigeon-crypto` `node_pow.rs`).
    (b"pigeon.node-peerid-pow.v1", Kind::HashPrefix),
    // ADR 0009 section 2.1: the object root over the manifest of a large object
    // of the data plane (`pigeon-crypto` `object_blocks.rs`).
    (b"pigeon.object-manifest.v1", Kind::HashPrefix),
    // [A4] ADR 0025 §2.4: the fingerprint of a linking code.
    (b"pigeon.linking-fingerprint.v1", Kind::HashPrefix),
    (b"pigeon.rendezvous.name-key.v1", Kind::HkdfInfo),
    (b"pigeon.rendezvous.seal-key.v1", Kind::HkdfInfo),
    (b"pigeon.rendezvous.nonce-key.v1", Kind::HkdfInfo),
    (b"pigeon.random.rendezvous-nonce.v1", Kind::HkdfInfo),
    // ADR 0002 section 2.12: the record tag key and the record-set key of the
    // client store, two HKDF expands of the database key
    // (`pigeon-crypto` `local_protection/record_tag.rs`).
    (b"pigeon.store.record-tag.v1", Kind::HkdfInfo),
    (b"pigeon.store.record-set.v1", Kind::HkdfInfo),
];

/// Registered strings that the design fixes (ADR 0001 §2.3.1 and spec §3.13.10
/// [A5], ADR 0011 §2.2, ADR 0006 §2.4) but no code defines yet. Each one is
/// also in its kind's list above. The change that writes one in the code removes
/// it here.
pub(super) const DESIGNED_NOT_YET_IN_CODE: &[&str] = &[
    "pigeon.governance-op.v1",
    "pigeon.mls-binding.v1",
    "pigeon.account-seal.v1",
    // [A10] ADR 0013: its first six domains, the device auth key, the T1 value
    // and the node hedge key are in code, not in this list. The one below is
    // not in code; its row is in the inventory of ADR 0013 section 3.3 (row 10).
    "pigeon.random.mailbox-id.v1",
    // [A17] and [A18] ADR 0013 rows 23 and 24: both hedged nonces are defined
    // in `pigeon-crypto` ([A25]), so they are not in this list.
    // [A14] ADR 0014: the four swarm-key prefixes below are not defined in
    // `pigeon-proto` yet; its two signing domains are, so they are not listed.
    "pigeon.identity-doc-key.v1",
    "pigeon.device-list-key.v1",
    "pigeon.profile-key.v1",
    "pigeon.device-bundle-key.v1",
    // [A19] ADR 0010 section 2.3: `pigeon-proto` defines none of the five yet.
    "pigeon.rendezvous.name-key.v1",
    "pigeon.rendezvous.seal-key.v1",
    "pigeon.rendezvous.nonce-key.v1",
    "pigeon.random.rendezvous-nonce.v1",
    "pigeon.rendezvous-envelope.v1",
    // [A21] ADR 0021 section 2.10: the registration domain and the read,
    // write and intro-read proof domains are defined in `pigeon-proto`; the
    // mailbox id prefix, the two hedged infos and the intro queue key
    // (`intro_queue_key.rs`) in `pigeon-crypto`, so none is in this list.
    // `pigeon.random.mailbox-id.v1` above is withdrawn: it stays here for good.
    // [A12] The ML-DSA-65 identity key seed label, withdrawn when the identity
    // key moved to ML-DSA-87 (spec §3.13.2): it stays here for good.
    "pigeon.identity-pq.v1",
    // The label and the peer point DST of the factor kind 0x01, withdrawn before any
    // wrap of it existed (ADR 0008 section 2.8 rule 4): they stay here for good.
    "pigeon.factor.macos-se.v1",
    "pigeon.factor.macos-se.peer.v1",
];

/// The first byte of every serialized libsignal public key that the identity
/// key can sign, at libsignal `b2a5c30` (ADR 0001 §2.3.1): `0x05`
/// (`KeyType::Djb`, `rust/core/src/curve.rs`, signed prekeys) and the three KEM
/// types of `rust/protocol/src/kem.rs` for Kyber prekeys, `0x07`
/// (`KeyType::Kyber768`, cargo feature `kyber768`, off), `0x08`
/// (`KeyType::Kyber1024`, always built and read) and `0x0A`
/// (`KeyType::MLKEM1024`, cargo feature `mlkem1024`, the one Pigeon generates;
/// ADR 0012 section 4).
///
/// This is a collision deny set, not the accept set of the Kyber prekey
/// (`directory::limits::ML_KEM_1024_KEY_TYPE`): a byte stays here as long as
/// libsignal can parse a key that starts with it, whatever Pigeon generates.
/// An identity-key domain never starts with one, so no signed record can be
/// read as a signed key.
const LIBSIGNAL_KEY_TYPE_BYTES: &[u8] = &[0x05, 0x07, 0x08, 0x0A];

/// The common start of every registered string.
pub(super) const PIGEON_PREFIX: &str = "pigeon.";

/// What a `pigeon.` string separates, as written in the registry table's Kind column.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    HkdfInfo,
    HashPrefix,
    SigningDomain,
    IdentitySigningDomain,
    /// [A19] Domain signed with a node's per-network libp2p identity key.
    NodeKeySigningDomain,
    /// [A21] Domain signed with a mailbox key `MK` (ADR 0021 §2.1).
    MailboxKeySigningDomain,
    /// [A21] Domain signed with a mailbox write key `WK` (ADR 0021 §2.1).
    MailboxWriteKeySigningDomain,
    /// [A7] RFC 9380 `hash_to_curve` domain separation tag (ADR 0008 §2.8).
    HashToCurveDst,
    /// [A7] Fixed message a hardware key MACs or signs (ADR 0008 §2.8).
    HardwareInput,
    /// [A9] Purpose string at the start of an AEAD's associated data (the
    /// database key wrapped under the root key).
    AeadAssociatedData,
}

/// Every registered string with its kind.
pub(super) fn registered_strings() -> Vec<(String, Kind)> {
    let device_auth = DEVICE_AUTH_SIGNING_DOMAINS
        .iter()
        .map(|domain| (domain.as_bytes(), Kind::SigningDomain));
    let identity = IDENTITY_KEY_SIGNING_DOMAINS
        .iter()
        .map(|domain| (domain.as_bytes(), Kind::IdentitySigningDomain));
    let node = NODE_KEY_SIGNING_DOMAINS
        .iter()
        .map(|domain| (*domain, Kind::NodeKeySigningDomain));
    let mailbox = MAILBOX_KEY_SIGNING_DOMAINS
        .iter()
        .map(|domain| (domain.as_bytes(), Kind::MailboxKeySigningDomain));
    let mailbox_write = MAILBOX_WRITE_KEY_SIGNING_DOMAINS
        .iter()
        .map(|domain| (domain.as_bytes(), Kind::MailboxWriteKeySigningDomain));
    OTHER_PIGEON_STRINGS
        .iter()
        .copied()
        .chain(device_auth)
        .chain(identity)
        .chain(node)
        .chain(mailbox)
        .chain(mailbox_write)
        .map(|(bytes, kind)| (String::from_utf8_lossy(bytes).into_owned(), kind))
        .collect()
}

/// The signing domains of every key, device auth first, then identity, then
/// node network key ([A19]), then mailbox key and mailbox write key ([A21]).
pub(super) fn all_signing_domains() -> Vec<&'static [u8]> {
    [
        bytes_of(DEVICE_AUTH_SIGNING_DOMAINS),
        bytes_of(IDENTITY_KEY_SIGNING_DOMAINS),
        NODE_KEY_SIGNING_DOMAINS.to_vec(),
        bytes_of(MAILBOX_KEY_SIGNING_DOMAINS),
        bytes_of(MAILBOX_WRITE_KEY_SIGNING_DOMAINS),
    ]
    .concat()
}

/// The strings of a list of typed domains.
fn bytes_of<K>(domains: &[SigningDomain<K>]) -> Vec<&'static [u8]> {
    domains.iter().map(|domain| domain.as_bytes()).collect()
}

/// [A19] `(domain, context)` for every domain in `domains` that is
/// prefix-related to a libp2p signing context of [`LIBP2P_SIGNING_CONTEXTS`].
fn libp2p_collisions(domains: &[&[u8]]) -> Vec<(String, String)> {
    let mut collisions = Vec::new();
    for domain in domains {
        for context in LIBP2P_SIGNING_CONTEXTS {
            if domain.starts_with(context) || context.starts_with(domain) {
                collisions.push((
                    domain.escape_ascii().to_string(),
                    context.escape_ascii().to_string(),
                ));
            }
        }
    }
    collisions
}

/// Whether `domain` starts with a libsignal key type byte (or is empty, which
/// names no purpose either).
fn starts_with_a_key_type_byte(domain: &[u8]) -> bool {
    domain
        .first()
        .is_none_or(|first| LIBSIGNAL_KEY_TYPE_BYTES.contains(first))
}

/// The prefix-related pairs of `domains`, as strings.
fn named_prefix_related_pairs(domains: &[&[u8]]) -> Vec<(String, String)> {
    prefix_related_pairs(domains)
        .iter()
        .map(|(i, j)| {
            (
                String::from_utf8_lossy(domains[*i]).into_owned(),
                String::from_utf8_lossy(domains[*j]).into_owned(),
            )
        })
        .collect()
}

/// Index pairs `(i, j)`, `i < j`, where one domain is a prefix of the other
/// (equal domains count: each is a prefix of the other).
fn prefix_related_pairs(domains: &[&[u8]]) -> Vec<(usize, usize)> {
    let mut pairs = Vec::new();
    for (i, first) in domains.iter().enumerate() {
        for (j, second) in domains.iter().enumerate().skip(i + 1) {
            if first.starts_with(second) || second.starts_with(first) {
                pairs.push((i, j));
            }
        }
    }
    pairs
}

/// Whether `domain` is `pigeon.<purpose>.v<N>`: purpose of lower-case ASCII
/// letters, digits and `-`; `N` a decimal number without a leading zero.
fn follows_the_label_form(domain: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(domain) else {
        return false;
    };
    let Some(rest) = text.strip_prefix(PIGEON_PREFIX) else {
        return false;
    };
    let Some((purpose, version)) = rest.rsplit_once(".v") else {
        return false;
    };
    let purpose_ok = !purpose.is_empty()
        && purpose
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
    let version_ok = !version.is_empty()
        && !version.starts_with('0')
        && version.bytes().all(|byte| byte.is_ascii_digit());
    purpose_ok && version_ok
}

/// [A7] Whether `label` is `pigeon.<segment>(.<segment>)*.v<N>`, each segment
/// of lower-case ASCII letters, digits and `-`: the form of ADR 0002 §2.6
/// (`pigeon.<purpose>[.<mode>].v<N>`) and ADR 0008 §2.8. Only strings that are
/// never a signed prefix may use it; they are not checked for prefix-freeness.
fn follows_the_segmented_label_form(label: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(label) else {
        return false;
    };
    let Some(rest) = text.strip_prefix(PIGEON_PREFIX) else {
        return false;
    };
    let Some((segments, version)) = rest.rsplit_once(".v") else {
        return false;
    };
    let segments_ok = segments.split('.').all(|segment| {
        !segment.is_empty()
            && segment
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    });
    let version_ok = !version.is_empty()
        && !version.starts_with('0')
        && version.bytes().all(|byte| byte.is_ascii_digit());
    segments_ok && version_ok
}

/// [A7] Whether `string` has the form its kind allows: a signing domain (either
/// key) and a hash prefix keep the one-purpose form of [A4] (both are prefixes
/// of variable data, where a prefix relation matters); HKDF infos, DSTs and
/// hardware inputs may add segments.
fn follows_the_form_of_its_kind(string: &[u8], kind: Kind) -> bool {
    match kind {
        Kind::SigningDomain
        | Kind::IdentitySigningDomain
        | Kind::NodeKeySigningDomain
        | Kind::MailboxKeySigningDomain
        | Kind::MailboxWriteKeySigningDomain
        | Kind::HashPrefix => follows_the_label_form(string),
        Kind::HkdfInfo | Kind::HashToCurveDst | Kind::HardwareInput | Kind::AeadAssociatedData => {
            follows_the_segmented_label_form(string)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The rule itself (ADR 0001 section 2.3.1).

    #[test]
    fn no_two_signing_domains_are_prefix_related() {
        let named = named_prefix_related_pairs(&bytes_of(DEVICE_AUTH_SIGNING_DOMAINS));
        assert!(
            named.is_empty(),
            "prefix-related signing domains: {named:?}"
        );
    }

    /// The identifier and seed labels of spec §3.13.7 and §3.13.2, live and
    /// withdrawn, are prefix-free against each other (one label never reads as
    /// the start of another).
    #[test]
    fn the_account_id_and_identity_key_labels_are_prefix_free() {
        let labels: &[&[u8]] = &[
            b"pigeon.account-id.v1",
            b"pigeon.account-id.v2",
            b"pigeon.identity.v1",
            b"pigeon.identity-pq.v1",
            b"pigeon.identity-pq.v2",
            b"pigeon.identity-pq-key-hash.v1",
        ];
        for label in labels {
            assert!(
                registered_strings()
                    .iter()
                    .any(|(string, _)| string.as_bytes() == *label),
                "not registered: {}",
                String::from_utf8_lossy(label)
            );
        }
        let named = named_prefix_related_pairs(labels);
        assert!(named.is_empty(), "prefix-related labels: {named:?}");
    }

    #[test]
    fn no_two_identity_key_domains_are_prefix_related() {
        let named = named_prefix_related_pairs(&bytes_of(IDENTITY_KEY_SIGNING_DOMAINS));
        assert!(
            named.is_empty(),
            "prefix-related identity-key domains: {named:?}"
        );
    }

    #[test]
    fn no_identity_key_domain_is_prefix_related_to_a_device_auth_domain() {
        let named = named_prefix_related_pairs(&all_signing_domains());
        assert!(
            named.is_empty(),
            "prefix-related signing domains across keys: {named:?}"
        );
    }

    /// ADR 0036 rule 3: each subscribe domain is registered under the key that
    /// signs it and differs from every domain of its family at the byte named
    /// there (15 for `pigeon.mailbox-`, 13 for `pigeon.intro-`).
    #[test]
    fn the_notify_domains_differ_from_their_family_at_the_byte_adr_0036_names() {
        let mailbox_notify = MAILBOX_NOTIFY_DOMAIN.as_bytes();
        let intro_notify = INTRO_NOTIFY_DOMAIN.as_bytes();
        assert!(bytes_of(MAILBOX_KEY_SIGNING_DOMAINS).contains(&mailbox_notify));
        assert!(bytes_of(DEVICE_AUTH_SIGNING_DOMAINS).contains(&intro_notify));
        let first_difference =
            |first: &[u8], second: &[u8]| first.iter().zip(second).position(|(a, b)| a != b);
        for (notify, family, byte) in [
            (mailbox_notify, &b"pigeon.mailbox-"[..], 15),
            (intro_notify, &b"pigeon.intro-"[..], 13),
        ] {
            let neighbours: Vec<&[u8]> = all_signing_domains()
                .into_iter()
                .filter(|domain| domain.starts_with(family) && *domain != notify)
                .collect();
            assert!(!neighbours.is_empty(), "{}", family.escape_ascii());
            for neighbour in neighbours {
                assert_eq!(
                    first_difference(notify, neighbour),
                    Some(byte),
                    "`{}` against `{}`",
                    notify.escape_ascii(),
                    neighbour.escape_ascii()
                );
            }
        }
    }

    #[test]
    fn no_identity_key_domain_starts_with_a_libsignal_key_type_byte() {
        for domain in bytes_of(IDENTITY_KEY_SIGNING_DOMAINS) {
            assert!(
                !starts_with_a_key_type_byte(domain),
                "`{}` starts with a key type byte",
                domain.escape_ascii()
            );
        }
    }

    #[test]
    fn no_node_key_domain_is_prefix_related_to_a_libp2p_signing_context() {
        let collisions = libp2p_collisions(NODE_KEY_SIGNING_DOMAINS);
        assert!(
            collisions.is_empty(),
            "node-key domains that collide with libp2p: {collisions:?}"
        );
    }

    #[test]
    fn every_registered_string_is_distinct() {
        let strings = registered_strings();
        for (index, (string, _)) in strings.iter().enumerate() {
            let repeats = strings
                .iter()
                .skip(index + 1)
                .filter(|(other, _)| other == string);
            assert_eq!(repeats.count(), 0, "`{string}` is registered twice");
        }
    }

    #[test]
    fn the_admission_token_prefix_is_in_the_registry_and_prefix_free() {
        const PREFIX: &str = "pigeon.admission-token.v1";
        let strings = registered_strings();
        assert!(
            strings
                .iter()
                .any(|(string, kind)| string == PREFIX && *kind == Kind::HashPrefix),
            "`{PREFIX}` is a registered hash prefix"
        );
        let bytes: Vec<&[u8]> = strings
            .iter()
            .map(|(string, _)| string.as_bytes())
            .collect();
        let related: Vec<(String, String)> = prefix_related_pairs(&bytes)
            .into_iter()
            .filter(|(i, j)| strings[*i].0 == PREFIX || strings[*j].0 == PREFIX)
            .map(|(i, j)| (strings[i].0.clone(), strings[j].0.clone()))
            .collect();
        assert!(
            related.is_empty(),
            "`{PREFIX}` is prefix-related to registered strings: {related:?}"
        );
    }

    #[test]
    fn every_registered_string_follows_the_label_form() {
        for (string, kind) in registered_strings() {
            assert!(
                follows_the_form_of_its_kind(string.as_bytes(), kind),
                "`{string}` ({kind:?})"
            );
        }
    }

    #[test]
    fn a_signing_domain_or_hash_prefix_may_not_use_the_segmented_form() {
        for kind in [
            Kind::SigningDomain,
            Kind::IdentitySigningDomain,
            Kind::HashPrefix,
        ] {
            assert!(!follows_the_form_of_its_kind(
                b"pigeon.mailbox.get.v1",
                kind
            ));
        }
        for kind in [
            Kind::HkdfInfo,
            Kind::HashToCurveDst,
            Kind::HardwareInput,
            Kind::AeadAssociatedData,
        ] {
            assert!(follows_the_form_of_its_kind(b"pigeon.mailbox.get.v1", kind));
        }
    }

    #[test]
    fn malformed_segmented_labels_are_refused() {
        for bad in [
            b"pigeon.factor..v1".as_slice(),
            b"pigeon..factor.v1",
            b"pigeon.factor.macos-se.",
            b"pigeon.factor.macos-se.v",
            b"pigeon.factor.macos-se.v01",
            b"pigeon.factor.macOS.v1",
            b"pigeon.factor.macos se.v1",
            b"pigeon.factor.macos-se.v1\0",
            b"pigeon.v1",
            b"signal.factor.macos-se.v1",
            b"",
            b"pigeon.factor.\xff.v1",
        ] {
            assert!(!follows_the_segmented_label_form(bad), "{bad:?}");
        }
        assert!(follows_the_segmented_label_form(
            b"pigeon.factor.macos-se.peer.v1"
        ));
        assert!(follows_the_segmented_label_form(b"pigeon.unlock.v1"));
    }

    #[test]
    fn every_designed_string_is_registered() {
        let registered: Vec<String> = registered_strings().into_iter().map(|(s, _)| s).collect();
        for string in DESIGNED_NOT_YET_IN_CODE {
            assert!(
                registered.iter().any(|known| known == string),
                "`{string}` is listed as designed but is in no registry list"
            );
        }
    }

    // Planted-bug controls for the rule.

    #[test]
    fn a_domain_that_extends_another_is_reported_in_either_order() {
        let short: &[u8] = b"pigeon.mailbox-get.v1";
        let long: &[u8] = b"pigeon.mailbox-get.v10";
        assert_eq!(prefix_related_pairs(&[short, long]), vec![(0, 1)]);
        assert_eq!(prefix_related_pairs(&[long, short]), vec![(0, 1)]);
        let other: &[u8] = b"pigeon.registration.v1";
        assert_eq!(prefix_related_pairs(&[other, long, short]), vec![(1, 2)]);
    }

    #[test]
    fn a_domain_that_starts_with_a_key_type_byte_is_reported() {
        for bad in [
            b"\x05pigeon.handle-entry.v1".as_slice(),
            b"\x05",
            b"\x07",
            b"",
        ] {
            assert!(starts_with_a_key_type_byte(bad), "{bad:?}");
        }
        for good in [
            b"pigeon.handle-entry.v1".as_slice(),
            b"\x06pigeon",
            b"\x09",
            b"\x0B",
            b"p\x05",
            b"p\x0A",
        ] {
            assert!(!starts_with_a_key_type_byte(good), "{good:?}");
        }
    }

    /// Negative control of the deny set for the ML-KEM-1024 type byte, the one
    /// Pigeon generates (ADR 0012 section 4).
    #[test]
    fn a_domain_starting_with_the_mlkem1024_type_byte_is_refused() {
        for bad in [b"\x0A".as_slice(), b"\x0Apigeon.handle-entry.v1"] {
            assert!(starts_with_a_key_type_byte(bad), "{bad:?}");
        }
    }

    /// Negative control of the deny set for the round-3 Kyber1024 type byte:
    /// Pigeon no longer generates it, but libsignal still parses it, so it
    /// stays denied.
    #[test]
    fn a_domain_starting_with_the_kyber1024_type_byte_is_refused() {
        for bad in [b"\x08".as_slice(), b"\x08pigeon.handle-entry.v1"] {
            assert!(starts_with_a_key_type_byte(bad), "{bad:?}");
        }
    }

    #[test]
    fn a_domain_prefix_related_to_a_libp2p_context_is_reported() {
        // Planted bugs: a domain that starts with the Noise prefix, one that
        // is a prefix of the TLS prefix, and the exact signed-envelope start
        // of the peer record.
        let noise: &[u8] = b"noise-libp2p-static-key:pigeon";
        let tls: &[u8] = b"libp2p-tls";
        let envelope: &[u8] = b"\x12libp2p-peer-record";
        let reported = libp2p_collisions(&[noise, tls, envelope]);
        assert_eq!(reported.len(), 3, "{reported:?}");
        let fine: &[u8] = b"pigeon.rendezvous-envelope.v1";
        assert_eq!(libp2p_collisions(&[fine]), []);
    }

    #[test]
    fn a_device_auth_domain_that_extends_an_identity_key_domain_is_reported() {
        let identity: &[u8] = b"pigeon.handle-entry.v1";
        let device_auth: &[u8] = b"pigeon.handle-entry.v1-device";
        assert_eq!(
            named_prefix_related_pairs(&[device_auth, identity]),
            [(
                "pigeon.handle-entry.v1-device".to_owned(),
                "pigeon.handle-entry.v1".to_owned()
            )]
        );
    }

    #[test]
    fn two_equal_domains_are_reported() {
        let domain: &[u8] = b"pigeon.mailbox-get.v1";
        assert_eq!(prefix_related_pairs(&[domain, domain]), vec![(0, 1)]);
    }

    #[test]
    fn unrelated_domains_are_not_reported() {
        let first: &[u8] = b"pigeon.mailbox-get.v1";
        let second: &[u8] = b"pigeon.mailbox-get.v2";
        let third: &[u8] = b"pigeon.registration.v1";
        assert_eq!(prefix_related_pairs(&[first, second, third]), []);
        assert_eq!(prefix_related_pairs(&[]), []);
    }

    #[test]
    fn malformed_labels_are_refused() {
        for bad in [
            b"pigeon.mailbox-get".as_slice(),
            b"pigeon.mailbox-get.v",
            b"pigeon.mailbox-get.v01",
            b"pigeon.mailbox-get.v1x",
            b"pigeon.Mailbox.v1",
            b"pigeon..v1",
            b"pigeon.mailbox get.v1",
            b"pigeon.mailbox-get.v1\0",
            b"signal.mailbox-get.v1",
            b"",
            b"pigeon.\xff.v1",
        ] {
            assert!(!follows_the_label_form(bad), "{bad:?}");
        }
        assert!(follows_the_label_form(b"pigeon.mailbox-get.v12"));
    }
}
