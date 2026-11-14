// SPDX-License-Identifier: AGPL-3.0-only
//! The registry of domain-separation prefixes signed with the device auth key
//! or with the account identity key (spec §3.13.10, rules A4 and A5), and the
//! tests that keep it complete.
//!
//! A signed message is `domain || fields`, and the domain carries no length.
//! If one domain were a prefix of another, the bytes signed for the longer one
//! would also start with the shorter one, and the domain would no longer name
//! one purpose. The tests here fail when two registered domains are
//! prefix-related or equal, across both keys. An identity-key domain must also
//! not start with a libsignal key type byte, because the identity key also
//! signs serialized prekeys (spec §3.13.10 [A5]).
//!
//! [`DEVICE_AUTH_SIGNING_DOMAINS`], [`IDENTITY_KEY_SIGNING_DOMAINS`],
//! [`NODE_KEY_SIGNING_DOMAINS`], [`MAILBOX_KEY_SIGNING_DOMAINS`] and
//! [`MAILBOX_WRITE_KEY_SIGNING_DOMAINS`] are the single places a domain is
//! registered. A new domain cannot bypass them:
//! `every_pigeon_literal_in_the_workspace_is_registered` scans every `.rs` file
//! under `crates/` and `apps/` for string literals that start with `pigeon.`
//! and fails on any that is in no list, and `the_spec_registry_matches_the_code`
//! fails when the table of spec §3.13.10 and the lists differ. This file is left out of
//! the scan, so its fixtures cannot register anything.
//!
//! A string that is designed (in the spec) but not yet written in
//! the code is listed in [`DESIGNED_NOT_YET_IN_CODE`] as well as in its kind's
//! list. The stale check skips it, and `no_designed_string_is_in_the_code_yet`
//! fails as soon as the code defines it, so the card that implements it must
//! take it off that list and change the spec row's "Defined in" cell.
//!
//! Known escapes (follow-up fixtures, per the handbook rule for guards): a
//! literal built with `concat!` or from separate tokens, and a domain written
//! as a byte array.
//!
//! The module is compiled for tests only: nothing at run time reads the list.
//!
//! Submodules (ADR 0011): `cross_protocol` proves that no registered domain
//! collides with a libsignal signing context or decodes as protobuf, and
//! `spec_identity_domains` keeps the record table of spec §3.9.2 equal to the
//! identity-key list.

mod cross_protocol;
mod spec_identity_domains;

use std::fs;
use std::path::{Path, PathBuf};

use crate::challenge::{GET_PROOF_DOMAIN, REGISTER_PROOF_DOMAIN};
use crate::directory::{DEVICE_BUNDLE_DOMAIN, PREKEY_BATCH_DOMAIN};
use crate::identity_records::{DEVICE_LIST_DOMAIN, IDENTITY_DOC_DOMAIN, PROFILE_DOMAIN};
use crate::mailbox_v1::{
    INTRO_CONFIRM_DOMAIN, INTRO_READ_DOMAIN, LINKING_BUNDLE_DOMAIN, LINKING_CLOSE_DOMAIN,
    LINKING_CONFIRM_DOMAIN, MAILBOX_CONFIRM_DOMAIN, MAILBOX_KEYS_DOMAIN, MAILBOX_PUT_DOMAIN,
    MAILBOX_READ_DOMAIN,
};
use crate::session_binding::SESSION_BINDING_DOMAIN;

/// Every domain prefix signed with the device auth key. Adding a signing
/// domain is one line here, naming the `pigeon-proto` constant that the
/// message builder uses, plus one row in the spec §3.13.10 table.
/// [A14] The third and fourth are the static part of a device bundle and a
/// batch of one-time prekeys (ADR 0014 §2.6), defined in `crate::directory`
/// (PS-310). [A20] The fifth is the CB1 session binding (ADR 0011 §2.6,
/// PS-488), defined in `crate::session_binding` (PS-481). [A21] The first two
/// are retired (ADR 0021 §2.10): they stay registered because old signatures
/// exist, and nothing signs them any more (PS-501 removed the last message
/// builders, in `crate::challenge`). The sixth is the intro-queue read proof
/// (ADR 0021 §2.7), defined in `crate::mailbox_v1` (PS-494). The seventh is the
/// close proof of a device-linking invitation, signed by the temporary device
/// key (ADR 0025 §2.6.5, PS-594). [A29] The eighth is the confirm of the
/// temporary intro queue, signed by the same key (ADR 0025 §2.8.3, PS-827).
/// [A32] The ninth is the confirm of a device's own intro queue, signed by its
/// device auth key and bound to one node (ADR 0021 §2.7, §2.10).
const DEVICE_AUTH_SIGNING_DOMAINS: &[&[u8]] = &[
    GET_PROOF_DOMAIN,
    REGISTER_PROOF_DOMAIN,
    DEVICE_BUNDLE_DOMAIN,
    PREKEY_BATCH_DOMAIN,
    SESSION_BINDING_DOMAIN,
    INTRO_READ_DOMAIN,
    LINKING_CLOSE_DOMAIN,
    LINKING_CONFIRM_DOMAIN,
    INTRO_CONFIRM_DOMAIN,
];

/// [A21] Every domain prefix signed with a mailbox key `MK` (a per-mailbox
/// libsignal key pair, never the device auth key; ADR 0021 §2.1): the
/// registration record (§2.3), the read proof (§2.4) and, [A32], the mailbox
/// confirm (§2.8, §2.10). All are defined in `mailbox_v1/domains.rs`.
const MAILBOX_KEY_SIGNING_DOMAINS: &[&[u8]] = &[
    MAILBOX_KEYS_DOMAIN,
    MAILBOX_READ_DOMAIN,
    MAILBOX_CONFIRM_DOMAIN,
];

/// [A21] Every domain prefix signed with a mailbox write key `WK` (ADR 0021
/// §2.1): the write proof of `Put` (§2.5), defined in `mailbox_v1/domains.rs`
/// (PS-494).
const MAILBOX_WRITE_KEY_SIGNING_DOMAINS: &[&[u8]] = &[MAILBOX_PUT_DOMAIN];

/// Every domain prefix signed with the account identity key (spec §3.13.10
/// [A5]). The identity key is a different key from every device auth key
/// (`crates/crypto/src/device_auth.rs`), so a signature by one never verifies
/// under the other; the domains are still kept prefix-free against the device
/// auth domains, because it costs nothing and holds if keys are ever shared.
/// One domain per record the identity key signs (ADR 0011 §2.2). Each one is
/// written out here until the card that implements its record defines it in
/// `pigeon-proto` (PS-157 for `HandleEntry`, PS-042 for the governance log,
/// the MLS binding card for the binding certificate, PS-529 for the account
/// seal); then its line names that
/// constant. PS-020 defined `IdentityDoc`, `DeviceList` and `Profile` in
/// `crate::identity_records`. PS-594 defined the linking bundle, signed by the
/// temporary identity key of a device-linking invitation (ADR 0025 §2.3), in
/// `crate::mailbox_v1`.
const IDENTITY_KEY_SIGNING_DOMAINS: &[&[u8]] = &[
    b"pigeon.handle-entry.v1",
    IDENTITY_DOC_DOMAIN,
    DEVICE_LIST_DOMAIN,
    PROFILE_DOMAIN,
    b"pigeon.governance-op.v1",
    b"pigeon.mls-binding.v1",
    LINKING_BUNDLE_DOMAIN,
    b"pigeon.account-seal.v1",
];

/// [A19] Every domain prefix signed with a node's per-network libp2p identity
/// key (Ed25519, the key behind its `PeerId` in that network, ADR 0003 §3.1).
/// That key also signs the libp2p handshakes and envelopes listed in
/// [`LIBP2P_SIGNING_CONTEXTS`], so a domain here must not be prefix-related to
/// any of them. The sealed rendezvous record's envelope (ADR 0010 §2.3.5) is
/// written out until PS-030 defines it in `pigeon-proto`.
const NODE_KEY_SIGNING_DOMAINS: &[&[u8]] = &[b"pigeon.rendezvous-envelope.v1"];

/// [A19] The fixed prefix of every message libp2p signs with a node identity
/// key, at the pinned versions: the Noise static-key payload
/// (`libp2p-noise` 0.47.0 `protocol.rs`, `STATIC_KEY_DOMAIN`), the TLS
/// certificate extension (`libp2p-tls` 0.7.0 `certificate.rs`,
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

/// The `pigeon.` strings that are not signing domains: HKDF infos (spec
/// §3.13.2), the `AccountId` hash prefix (§3.13.7) and the username index-key hash
/// prefixes (spec §3.6.4, [A5]). The first three are defined in `pigeon-crypto`,
/// which this crate cannot depend on, so they are written out here; the scan
/// proves each one still exists in the code. [A7] The local-protection labels
/// (ADR 0002 §2.6, ADR 0008 §2.8 and §2.9): the unlock and factor HKDF infos,
/// the RFC 9380 `hash_to_curve` DSTs of the peer points and the fixed inputs
/// the TPM adapters MAC or sign. Until the factor module (PS-210) exists they are
/// written only in `crates/crypto/tests/factor_vectors.rs`.
const OTHER_PIGEON_STRINGS: &[(&[u8], Kind)] = &[
    (b"pigeon.identity.v1", Kind::HkdfInfo),
    // ADR 0012 section 2.8 (PS-265): the ML-DSA-65 identity key seed.
    (b"pigeon.identity-pq.v1", Kind::HkdfInfo),
    (b"pigeon.history.v1", Kind::HkdfInfo),
    // ADR 0019 section 2.3 (F1): the per-object key of encrypted history.
    (b"pigeon.history.object-key.v1", Kind::HkdfInfo),
    (b"pigeon.account-id.v1", Kind::HashPrefix),
    // [A13] ADR 0011 section 2.6, decision S2 (PS-020): the device part of a
    // libsignal address name.
    (b"pigeon.device-address.v1", Kind::HashPrefix),
    // [A28] spec §3.13.8 (PS-811): the short fingerprint of a device
    // key, shown on the Devices rows and in the own-device notices.
    (b"pigeon.device-fingerprint.v1", Kind::HashPrefix),
    (b"pigeon.handle-index-key.v1", Kind::HashPrefix),
    (b"pigeon.handle-name-key.v1", Kind::HashPrefix),
    // [A14] The swarm keys of the identity records and of the device bundle
    // (ADR 0014 section 2.3, PS-308).
    (b"pigeon.identity-doc-key.v1", Kind::HashPrefix),
    (b"pigeon.device-list-key.v1", Kind::HashPrefix),
    (b"pigeon.profile-key.v1", Kind::HashPrefix),
    (b"pigeon.device-bundle-key.v1", Kind::HashPrefix),
    (b"pigeon.unlock.v1", Kind::HkdfInfo),
    (b"pigeon.unlock.nopw.v1", Kind::HkdfInfo),
    (b"pigeon.unlock.pwonly.v1", Kind::HkdfInfo),
    (b"pigeon.factor.macos-se.v1", Kind::HkdfInfo),
    (b"pigeon.factor.windows-tpm.v1", Kind::HkdfInfo),
    (b"pigeon.factor.windows-tpm-rsa.v1", Kind::HkdfInfo),
    (b"pigeon.factor.linux-tpm.v1", Kind::HkdfInfo),
    (b"pigeon.factor.os-keychain.v1", Kind::HkdfInfo),
    (b"pigeon.factor.macos-se.peer.v1", Kind::HashToCurveDst),
    (b"pigeon.factor.windows-tpm.peer.v1", Kind::HashToCurveDst),
    (b"pigeon.factor.linux-tpm.input.v1", Kind::HardwareInput),
    (
        b"pigeon.factor.windows-tpm-rsa.input.v1",
        Kind::HardwareInput,
    ),
    (b"pigeon.store.sqlcipher.v1", Kind::AeadAssociatedData),
    // [A17] The AAD label of the wrapped device auth key (PS-117).
    (b"pigeon.store.device-auth-key.v1", Kind::AeadAssociatedData),
    // [A18] The AAD label of the sealed private prekeys (PS-420).
    (b"pigeon.store.private-prekeys.v1", Kind::AeadAssociatedData),
    // [A23] The AAD labels of the sealed mailbox key and write key (PS-510).
    (b"pigeon.store.mailbox-key.v1", Kind::AeadAssociatedData),
    (
        b"pigeon.store.mailbox-write-key.v1",
        Kind::AeadAssociatedData,
    ),
    // [A30] The AAD label of a received write key sealed under the root key
    // (PS-864): its own kind, so a received record never opens as an own key.
    (
        b"pigeon.store.received-write-key.v1",
        Kind::AeadAssociatedData,
    ),
    // [A27] The AAD label of the sealed seed (PS-826).
    (b"pigeon.store.seed.v1", Kind::AeadAssociatedData),
    // [A10] The hedged-randomness infos of ADR 0013 section 3.3 (card PS-234).
    (b"pigeon.random.root-key.v1", Kind::HkdfInfo),
    (b"pigeon.random.hedge-key.v1", Kind::HkdfInfo),
    (b"pigeon.random.wrap-salt.v1", Kind::HkdfInfo),
    (b"pigeon.random.wrap-nonce.v1", Kind::HkdfInfo),
    (b"pigeon.random.database-key.v1", Kind::HkdfInfo),
    (b"pigeon.random.database-key-nonce.v1", Kind::HkdfInfo),
    (b"pigeon.random.device-auth-key.v1", Kind::HkdfInfo),
    // [A21] Withdrawn by ADR 0021 §2.9 (the id is derived, not drawn): stays
    // registered so no other card takes the name; never defined in code.
    (b"pigeon.random.mailbox-id.v1", Kind::HkdfInfo),
    // [A21] ADR 0021 §2.9 (ADR 0013 rows 26 and 27): the hedged mailbox key
    // and write key.
    (b"pigeon.random.mailbox-key.v1", Kind::HkdfInfo),
    (b"pigeon.random.mailbox-write-key.v1", Kind::HkdfInfo),
    // [A23] The hedged AES-GCM nonces of the sealed mailbox key and write key
    // (ADR 0013 row 28; PS-510).
    (b"pigeon.random.mailbox-key-nonce.v1", Kind::HkdfInfo),
    (b"pigeon.random.mailbox-write-key-nonce.v1", Kind::HkdfInfo),
    // [A30] ADR 0013 row 30: the hedged AES-GCM nonce of a sealed received write
    // key (PS-864).
    (b"pigeon.random.received-write-key-nonce.v1", Kind::HkdfInfo),
    (b"pigeon.random.node-hedge-key.v1", Kind::HkdfInfo),
    (b"pigeon.random.os-keychain-value.v1", Kind::HkdfInfo),
    (b"pigeon.random.challenge-nonce.v1", Kind::HkdfInfo),
    // ADR 0019 section 2.4 (F1): the id of an encrypted history object.
    (b"pigeon.random.history-object-id.v1", Kind::HkdfInfo),
    // [A17] ADR 0013 row 23: the hedged wrap nonce of the device auth key (PS-238).
    (b"pigeon.random.device-auth-key-nonce.v1", Kind::HkdfInfo),
    // [A18] ADR 0013 row 24: the hedged seal nonce of the private prekeys (PS-238).
    (b"pigeon.random.private-prekeys-nonce.v1", Kind::HkdfInfo),
    // [A27] ADR 0013 row 29: the hedged seal nonce of the sealed seed (PS-826).
    (b"pigeon.random.seed-nonce.v1", Kind::HkdfInfo),
    // [A19] ADR 0010 section 2.3.3 and 2.3.4 (PS-188): the per-epoch name,
    // seal and nonce keys of the sealed rendezvous record, and its hedged
    // nonce (ADR 0013 row 25).
    // [A21] ADR 0021 §2.1 and §2.7: the mailbox id and the intro queue key.
    (b"pigeon.mailbox-id.v1", Kind::HashPrefix),
    (b"pigeon.intro-queue-key.v1", Kind::HashPrefix),
    // [A4] ADR 0025 §2.4 (PS-594): the fingerprint of a linking code.
    (b"pigeon.linking-fingerprint.v1", Kind::HashPrefix),
    (b"pigeon.rendezvous.name-key.v1", Kind::HkdfInfo),
    (b"pigeon.rendezvous.seal-key.v1", Kind::HkdfInfo),
    (b"pigeon.rendezvous.nonce-key.v1", Kind::HkdfInfo),
    (b"pigeon.random.rendezvous-nonce.v1", Kind::HkdfInfo),
];

/// Registered strings that the design fixes (spec §3.6.4 and §3.13.10 [A5],
/// ADR 0011 §2.2, ADR 0006 §2.4) but no code defines yet. Each one is also in
/// its kind's list above. The card that writes one in the code (named in the
/// doc of [`IDENTITY_KEY_SIGNING_DOMAINS`]; PS-157 for the three handle
/// strings) removes it here.
const DESIGNED_NOT_YET_IN_CODE: &[&str] = &[
    "pigeon.handle-entry.v1",
    "pigeon.handle-index-key.v1",
    "pigeon.handle-name-key.v1",
    "pigeon.governance-op.v1",
    "pigeon.mls-binding.v1",
    "pigeon.account-seal.v1",
    // [A10] ADR 0013: PS-235 defined the first six, PS-238 the device auth
    // key and PS-211 the T1 value (`pigeon-crypto` `random.rs`). The three
    // below are not in code yet; their rows and closing cards are in the
    // inventory of ADR 0013 section 3.3 (rows 10 to 12).
    "pigeon.random.mailbox-id.v1",
    "pigeon.random.node-hedge-key.v1",
    "pigeon.random.challenge-nonce.v1",
    // [A17] and [A18] ADR 0013 rows 23 and 24: PS-238 defined both hedged
    // nonces in `pigeon-crypto` ([A25]), so they left this list.
    // [A14] ADR 0014: PS-309 defines the four swarm-key prefixes in
    // `pigeon-proto`; PS-310 defined the two signing domains.
    "pigeon.identity-doc-key.v1",
    "pigeon.device-list-key.v1",
    "pigeon.profile-key.v1",
    "pigeon.device-bundle-key.v1",
    // [A19] ADR 0010 section 2.3 (PS-188): PS-030 defines all five.
    "pigeon.rendezvous.name-key.v1",
    "pigeon.rendezvous.seal-key.v1",
    "pigeon.rendezvous.nonce-key.v1",
    "pigeon.random.rendezvous-nonce.v1",
    "pigeon.rendezvous-envelope.v1",
    // [A21] ADR 0021 section 2.10 (PS-492): PS-493 defined the registration
    // domain in `pigeon-proto` and the mailbox id prefix and the two hedged
    // infos in `pigeon-crypto`; PS-494 defined the read, write and intro-read
    // proof domains in `pigeon-proto`; PS-555 defined the intro queue key in
    // `pigeon-crypto` (`intro_queue_key.rs`), so it left this list.
    // `pigeon.random.mailbox-id.v1` above is withdrawn: it stays here for good.
];

/// The first byte of every serialized libsignal public key that the identity
/// key can sign, at libsignal `b2a5c30` (spec §3.6.4): `0x05` (`KeyType::Djb`,
/// `rust/core/src/curve.rs`, signed prekeys) and the three KEM types of
/// `rust/protocol/src/kem.rs` for Kyber prekeys, `0x07` (`KeyType::Kyber768`,
/// cargo feature `kyber768`, off), `0x08` (`KeyType::Kyber1024`, always built
/// and read) and `0x0A` (`KeyType::MLKEM1024`, cargo feature `mlkem1024`, the
/// one Pigeon generates; ADR 0012 section 4 card PQ-15).
///
/// This is a collision deny set, not the accept set of the Kyber prekey
/// (`directory::limits::ML_KEM_1024_KEY_TYPE`): a byte stays here as long as
/// libsignal can parse a key that starts with it, whatever Pigeon generates.
/// An identity-key domain never starts with one, so no signed record can be
/// read as a signed key.
const LIBSIGNAL_KEY_TYPE_BYTES: &[u8] = &[0x05, 0x07, 0x08, 0x0A];

/// The value of the registry table's "Defined in" cell for a string in
/// [`DESIGNED_NOT_YET_IN_CODE`] (followed by the card that will define it).
const NOT_YET_IN_CODE: &str = "not yet in code";

/// The common start of every registered string.
const PIGEON_PREFIX: &str = "pigeon.";

/// The spec, relative to the workspace root; its §3.13.10 holds the registry
/// table between the two markers below.
const SPEC_PATH: &str = "docs/architecture/v1-design.md";
const REGISTRY_TABLE_START: &str = "<!-- pigeon-string-registry:start -->";
const REGISTRY_TABLE_END: &str = "<!-- pigeon-string-registry:end -->";

/// The workspace directories whose `.rs` files are scanned (every workspace member lives in one).
const SCANNED_DIRS: &[&str] = &["crates", "apps"];
/// Directory names skipped only directly under a crate root (a directory that
/// holds a `Cargo.toml`): build output and third-party code. The same name
/// deeper down, such as `src/target/`, is an ordinary module and is scanned.
const SKIPPED_DIR_NAMES: &[&str] = &["target", "node_modules"];
/// This file, relative to the workspace root.
const THIS_FILE: &str = "crates/proto/src/signing_domains.rs";

/// What a `pigeon.` string separates, as written in the registry table's Kind column.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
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
    /// [A9] Purpose string at the start of an AEAD's associated data (PS-021:
    /// the database key wrapped under the root key).
    AeadAssociatedData,
}

impl Kind {
    fn from_table_cell(cell: &str) -> Option<Self> {
        match cell {
            "HKDF info" => Some(Self::HkdfInfo),
            "hash prefix" => Some(Self::HashPrefix),
            "signing domain (device auth key)" => Some(Self::SigningDomain),
            "signing domain (identity key)" => Some(Self::IdentitySigningDomain),
            "signing domain (node network key)" => Some(Self::NodeKeySigningDomain),
            "signing domain (mailbox key)" => Some(Self::MailboxKeySigningDomain),
            "signing domain (mailbox write key)" => Some(Self::MailboxWriteKeySigningDomain),
            "hash-to-curve DST" => Some(Self::HashToCurveDst),
            "hardware input" => Some(Self::HardwareInput),
            "AEAD associated data" => Some(Self::AeadAssociatedData),
            _ => None,
        }
    }
}

/// Every registered string with its kind.
fn registered_strings() -> Vec<(String, Kind)> {
    let device_auth = DEVICE_AUTH_SIGNING_DOMAINS
        .iter()
        .map(|domain| (*domain, Kind::SigningDomain));
    let identity = IDENTITY_KEY_SIGNING_DOMAINS
        .iter()
        .map(|domain| (*domain, Kind::IdentitySigningDomain));
    let node = NODE_KEY_SIGNING_DOMAINS
        .iter()
        .map(|domain| (*domain, Kind::NodeKeySigningDomain));
    let mailbox = MAILBOX_KEY_SIGNING_DOMAINS
        .iter()
        .map(|domain| (*domain, Kind::MailboxKeySigningDomain));
    let mailbox_write = MAILBOX_WRITE_KEY_SIGNING_DOMAINS
        .iter()
        .map(|domain| (*domain, Kind::MailboxWriteKeySigningDomain));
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
fn all_signing_domains() -> Vec<&'static [u8]> {
    DEVICE_AUTH_SIGNING_DOMAINS
        .iter()
        .chain(IDENTITY_KEY_SIGNING_DOMAINS)
        .chain(NODE_KEY_SIGNING_DOMAINS)
        .chain(MAILBOX_KEY_SIGNING_DOMAINS)
        .chain(MAILBOX_WRITE_KEY_SIGNING_DOMAINS)
        .copied()
        .collect()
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

/// The contents of every string literal in `source` that starts with
/// `pigeon.`, skipping lines that are comments. An unterminated literal runs
/// to the end of the line, so it still shows up (and fails the registry check).
fn pigeon_literals(source: &str) -> Vec<String> {
    let quoted_prefix = format!("\"{PIGEON_PREFIX}");
    let mut found = Vec::new();
    for line in source.lines() {
        if line.trim_start().starts_with("//") {
            continue;
        }
        let mut rest = line;
        while let Some(start) = rest.find(&quoted_prefix) {
            let literal_and_after = &rest[start + 1..];
            let end = literal_and_after
                .find('"')
                .unwrap_or(literal_and_after.len());
            found.push(literal_and_after[..end].to_owned());
            rest = literal_and_after.get(end + 1..).unwrap_or("");
        }
    }
    found
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Every `.rs` file under `dir`, recursively, sorted, without hidden
/// directories and without the build output or third-party code of a crate root.
fn rust_files(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(current) = pending.pop() {
        for entry in fs::read_dir(&current).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            if path.is_dir() {
                if !name.starts_with('.') && !is_crate_root_output(&current, &name) {
                    pending.push(path);
                }
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                files.push(path);
            }
        }
    }
    files.sort();
    files
}

/// Whether `name`, a directory inside `parent`, is the build output or the
/// third-party code of a crate (or of the workspace, whose root also holds a
/// `Cargo.toml`).
fn is_crate_root_output(parent: &Path, name: &str) -> bool {
    SKIPPED_DIR_NAMES.contains(&name) && parent.join("Cargo.toml").is_file()
}

/// `(path relative to the workspace root, literal)` for every `pigeon.`
/// literal in the scanned directories, this file excluded.
fn workspace_literals() -> Vec<(String, String)> {
    let root = workspace_root();
    let mut found = Vec::new();
    for dir in SCANNED_DIRS {
        for path in rust_files(&root.join(dir)) {
            let relative = path
                .strip_prefix(&root)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            if relative == THIS_FILE {
                continue;
            }
            let source = fs::read_to_string(&path).unwrap();
            for literal in pigeon_literals(&source) {
                found.push((relative.clone(), literal));
            }
        }
    }
    found
}

/// One data row of the registry table.
#[derive(Debug, PartialEq, Eq)]
struct RegistryRow {
    string: String,
    bytes: usize,
    kind: Kind,
    /// The "Defined in" cell.
    defined_in: String,
}

/// The rows between the registry table markers. Fails on missing or repeated
/// markers, lines that are not table rows, malformed cells, unknown kinds,
/// repeated strings, and an empty table.
fn parse_registry_table(markdown: &str) -> Result<Vec<RegistryRow>, String> {
    if markdown.matches(REGISTRY_TABLE_START).count() != 1
        || markdown.matches(REGISTRY_TABLE_END).count() != 1
    {
        return Err("the table markers must appear exactly once each".to_owned());
    }
    let (_, after_start) = markdown
        .split_once(REGISTRY_TABLE_START)
        .unwrap_or_default();
    let Some((table, _)) = after_start.split_once(REGISTRY_TABLE_END) else {
        return Err("the end marker comes before the start marker".to_owned());
    };
    let lines: Vec<&str> = table
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    if lines.len() < 3 {
        return Err("the table has no data rows".to_owned());
    }
    let mut rows = Vec::new();
    // The first two lines are the header and the `|---|` separator.
    for line in &lines[2..] {
        let row = parse_registry_row(line)?;
        if rows
            .iter()
            .any(|seen: &RegistryRow| seen.string == row.string)
        {
            return Err(format!("`{}` is listed twice", row.string));
        }
        rows.push(row);
    }
    Ok(rows)
}

fn parse_registry_row(line: &str) -> Result<RegistryRow, String> {
    let cells: Vec<&str> = line
        .trim()
        .strip_prefix('|')
        .and_then(|inner| inner.strip_suffix('|'))
        .ok_or_else(|| format!("not a table row: {line}"))?
        .split(" | ")
        .map(str::trim)
        .collect();
    let [
        string_cell,
        bytes_cell,
        kind_cell,
        _input_cell,
        defined_in_cell,
        ..,
    ] = cells.as_slice()
    else {
        return Err(format!("too few cells: {line}"));
    };
    let string = string_cell
        .strip_prefix('`')
        .and_then(|inner| inner.strip_suffix('`'))
        .filter(|inner| inner.starts_with(PIGEON_PREFIX))
        .ok_or_else(|| format!("first cell is not a `pigeon.` string in backticks: {line}"))?;
    let bytes = bytes_cell
        .parse()
        .map_err(|_| format!("byte count is not a number: {line}"))?;
    let kind = Kind::from_table_cell(kind_cell).ok_or_else(|| format!("unknown kind: {line}"))?;
    Ok(RegistryRow {
        string: string.to_owned(),
        bytes,
        kind,
        defined_in: (*defined_in_cell).to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // The rule itself (spec §3.13.10 [A4]).

    #[test]
    fn no_two_signing_domains_are_prefix_related() {
        let named = named_prefix_related_pairs(DEVICE_AUTH_SIGNING_DOMAINS);
        assert!(
            named.is_empty(),
            "prefix-related signing domains: {named:?}"
        );
    }

    #[test]
    fn no_two_identity_key_domains_are_prefix_related() {
        let named = named_prefix_related_pairs(IDENTITY_KEY_SIGNING_DOMAINS);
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

    #[test]
    fn no_identity_key_domain_starts_with_a_libsignal_key_type_byte() {
        for domain in IDENTITY_KEY_SIGNING_DOMAINS {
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
    fn the_node_key_list_registers_the_rendezvous_envelope_domain() {
        // [A19] ADR 0010 §2.3.5: the only message Pigeon signs with the
        // per-network node key.
        assert_eq!(
            NODE_KEY_SIGNING_DOMAINS,
            [b"pigeon.rendezvous-envelope.v1".as_slice()]
        );
    }

    #[test]
    fn the_identity_list_registers_one_domain_per_signed_record() {
        // Spec §3.9.2: `HandleEntry`, `IdentityDoc`, `DeviceList`, `Profile`,
        // the governance-log operation, the MLS binding certificate, the
        // linking bundle and the account seal.
        assert_eq!(
            IDENTITY_KEY_SIGNING_DOMAINS,
            [
                b"pigeon.handle-entry.v1".as_slice(),
                b"pigeon.identity-doc.v1",
                b"pigeon.device-list.v1",
                b"pigeon.profile.v1",
                b"pigeon.governance-op.v1",
                b"pigeon.mls-binding.v1",
                b"pigeon.linking-bundle.v1",
                b"pigeon.account-seal.v1",
            ]
        );
    }

    #[test]
    fn the_handle_index_key_prefixes_are_registered_as_hash_prefixes() {
        let registered = registered_strings();
        for prefix in ["pigeon.handle-index-key.v1", "pigeon.handle-name-key.v1"] {
            assert!(
                registered.contains(&(prefix.to_owned(), Kind::HashPrefix)),
                "`{prefix}`"
            );
        }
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
    fn the_device_auth_list_registers_the_session_binding_domain() {
        // [A20] ADR 0011 §2.6, CB1: signed by the initiator's device auth
        // key, prefix-free against every other domain of every key.
        // Defined in code since PS-481 (`crate::session_binding`).
        assert!(DEVICE_AUTH_SIGNING_DOMAINS.contains(&SESSION_BINDING_DOMAIN));
        assert!(!DESIGNED_NOT_YET_IN_CODE.contains(&"pigeon.session-binding.v1"));
    }

    #[test]
    fn the_device_auth_list_registers_the_intro_read_domain() {
        // [A21] ADR 0021 §2.7: the intro-queue read proof is signed by the
        // device auth key, not by a mailbox key.
        assert!(DEVICE_AUTH_SIGNING_DOMAINS.contains(&INTRO_READ_DOMAIN));
        assert_eq!(INTRO_READ_DOMAIN, b"pigeon.intro-read.v1");
        // Defined in code since PS-494 (`crate::mailbox_v1`).
        assert!(!DESIGNED_NOT_YET_IN_CODE.contains(&"pigeon.intro-read.v1"));
    }

    #[test]
    fn the_device_auth_list_registers_the_intro_confirm_domain() {
        // [A32] ADR 0021 §2.7, §2.10: the intro confirm is signed by the
        // device auth key, never by a mailbox key, and its domain is its own
        // (it differs from the linking confirm only by the domain).
        assert!(DEVICE_AUTH_SIGNING_DOMAINS.contains(&INTRO_CONFIRM_DOMAIN));
        assert!(!MAILBOX_KEY_SIGNING_DOMAINS.contains(&INTRO_CONFIRM_DOMAIN));
        assert_eq!(INTRO_CONFIRM_DOMAIN, b"pigeon.intro-confirm.v1");
        assert_eq!(INTRO_CONFIRM_DOMAIN.len(), 23);
        assert_ne!(INTRO_CONFIRM_DOMAIN, LINKING_CONFIRM_DOMAIN);
        assert!(!DESIGNED_NOT_YET_IN_CODE.contains(&"pigeon.intro-confirm.v1"));
        // The mailbox confirm belongs to `MK` alone.
        assert!(!DEVICE_AUTH_SIGNING_DOMAINS.contains(&MAILBOX_CONFIRM_DOMAIN));
        assert_eq!(MAILBOX_CONFIRM_DOMAIN.len(), 25);
    }

    #[test]
    fn the_linking_strings_are_registered_under_their_kinds() {
        // [A4] ADR 0025 §2.12 (PS-594): the bundle is signed by the temporary
        // identity key, the close proof by the temporary device key, and the
        // fingerprint prefix is a hash prefix (defined in `pigeon-crypto`).
        assert!(IDENTITY_KEY_SIGNING_DOMAINS.contains(&LINKING_BUNDLE_DOMAIN));
        assert!(!DEVICE_AUTH_SIGNING_DOMAINS.contains(&LINKING_BUNDLE_DOMAIN));
        assert_eq!(LINKING_BUNDLE_DOMAIN, b"pigeon.linking-bundle.v1");
        assert_eq!(LINKING_BUNDLE_DOMAIN.len(), 24);
        assert!(DEVICE_AUTH_SIGNING_DOMAINS.contains(&LINKING_CLOSE_DOMAIN));
        assert!(!IDENTITY_KEY_SIGNING_DOMAINS.contains(&LINKING_CLOSE_DOMAIN));
        assert_eq!(LINKING_CLOSE_DOMAIN, b"pigeon.linking-close.v1");
        assert_eq!(LINKING_CLOSE_DOMAIN.len(), 23);
        let fingerprint = "pigeon.linking-fingerprint.v1";
        assert_eq!(fingerprint.len(), 29);
        assert!(registered_strings().contains(&(fingerprint.to_owned(), Kind::HashPrefix)));
        for string in [
            "pigeon.linking-bundle.v1",
            fingerprint,
            "pigeon.linking-close.v1",
        ] {
            assert!(!DESIGNED_NOT_YET_IN_CODE.contains(&string), "{string}");
        }
    }

    #[test]
    fn the_mailbox_key_lists_register_their_domains() {
        // [A21] ADR 0021 §2.10: three domains for `MK` (the confirm since
        // [A32]), one for `WK`; each key signs only its own list.
        assert_eq!(
            MAILBOX_KEY_SIGNING_DOMAINS,
            [
                b"pigeon.mailbox-keys.v1".as_slice(),
                b"pigeon.mailbox-read.v1",
                b"pigeon.mailbox-confirm.v1"
            ]
        );
        assert_eq!(
            MAILBOX_WRITE_KEY_SIGNING_DOMAINS,
            [b"pigeon.mailbox-put.v1".as_slice()]
        );
        // PS-493 defined the registration domain; PS-494 the read and put
        // domains; spec §3.13.10 [A32] the confirm.
        for domain in [
            "pigeon.mailbox-keys.v1",
            "pigeon.mailbox-read.v1",
            "pigeon.mailbox-confirm.v1",
            "pigeon.mailbox-put.v1",
        ] {
            assert!(
                !DESIGNED_NOT_YET_IN_CODE.contains(&domain),
                "`{domain}` is defined in code"
            );
        }
    }

    #[test]
    fn the_mailbox_hash_prefixes_and_hedged_infos_are_registered_with_their_kinds() {
        // [A21] ADR 0021 §2.9 and §2.10.
        let registered = registered_strings();
        for (string, kind) in [
            ("pigeon.mailbox-id.v1", Kind::HashPrefix),
            ("pigeon.intro-queue-key.v1", Kind::HashPrefix),
            ("pigeon.random.mailbox-key.v1", Kind::HkdfInfo),
            ("pigeon.random.mailbox-write-key.v1", Kind::HkdfInfo),
            // Withdrawn, but registered for good so no card takes the name.
            ("pigeon.random.mailbox-id.v1", Kind::HkdfInfo),
        ] {
            assert!(
                registered.contains(&(string.to_owned(), kind)),
                "`{string}`"
            );
        }
    }

    #[test]
    fn the_list_registers_the_get_and_register_proof_domains() {
        // [A21] Retired by ADR 0021 §2.10, but still registered and in code.
        assert!(DEVICE_AUTH_SIGNING_DOMAINS.contains(&b"pigeon.mailbox-get.v1".as_slice()));
        assert!(DEVICE_AUTH_SIGNING_DOMAINS.contains(&b"pigeon.mailbox-register.v1".as_slice()));
    }

    // Planted-bug controls for the rule.

    const RETIRED_PROOF_NAMES: [&str; 4] = [
        "GET_PROOF_DOMAIN",
        "REGISTER_PROOF_DOMAIN",
        "get_proof_message",
        "register_proof_message",
    ];
    const RETIRED_PROOF_LITERALS: [&str; 2] =
        ["pigeon.mailbox-get.v1", "pigeon.mailbox-register.v1"];
    // Files that may hold the retired names or strings: their definition, this
    // registry, and the crypto negative tests that sign the old layout.
    const RETIRED_PROOF_ALLOWED: [&str; 5] = [
        "crates/proto/src/challenge.rs",
        "crates/proto/src/signing_domains.rs",
        "crates/crypto/src/mailbox_read_proof/tests.rs",
        "crates/crypto/src/mailbox_write_proof/tests.rs",
        "crates/crypto/src/intro_read_proof/tests.rs",
    ];

    /// Every use of a retired proof identifier or string literal in `source`
    /// (the file at workspace-relative path `relative`); empty for an allowed file.
    /// Identifiers and bare strings are matched on non-comment lines only. A
    /// string literal (the text right after a `"`) is also matched on a line that
    /// starts with `//`, because inside a multi-line string such a line is data.
    fn retired_proof_uses(relative: &str, source: &str) -> Vec<String> {
        if RETIRED_PROOF_ALLOWED.contains(&relative) {
            return Vec::new();
        }
        let mut found = Vec::new();
        for (number, line) in source.lines().enumerate() {
            let comment = line.trim_start().starts_with("//");
            if comment {
                for literal in RETIRED_PROOF_LITERALS {
                    if line.contains(&format!("\"{literal}")) {
                        found.push(format!(
                            "{relative}:{} holds the retired string `{literal}`",
                            number + 1
                        ));
                    }
                }
            } else {
                for name in RETIRED_PROOF_NAMES.iter().chain(&RETIRED_PROOF_LITERALS) {
                    if line.contains(name) {
                        found.push(format!(
                            "{relative}:{} names the retired `{name}`",
                            number + 1
                        ));
                    }
                }
            }
        }
        found
    }

    #[test]
    fn no_code_path_uses_the_retired_get_and_register_proof_domains() {
        // Spec §3.13.10 [A21]: the two device-key mailbox domains stay registered as
        // retired; only the files in RETIRED_PROOF_ALLOWED may name them.
        let root = workspace_root();
        let mut found = Vec::new();
        for dir in SCANNED_DIRS {
            for file in rust_files(&root.join(dir)) {
                let relative = file
                    .strip_prefix(&root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                let source = fs::read_to_string(&file).unwrap();
                found.extend(retired_proof_uses(&relative, &source));
            }
        }
        assert!(found.is_empty(), "{found:#?}");
    }

    #[test]
    fn the_retired_proof_scan_fires_on_planted_uses() {
        // Negative controls: each source is planted in a file that is not allowed.
        let planted = [
            "let d = b\"pigeon.mailbox-get.v1\";",
            "let d = b\"pigeon.mailbox-register.v1\";",
            "let d = \"pigeon.mailbox-get.v1\".as_bytes();",
            "sign(GET_PROOF_DOMAIN, m)",
            "register_proof_message(a)",
            // Inside a raw multi-line string a `//` line is data, not a comment.
            "let s = r#\"\n// \"pigeon.mailbox-register.v1\"\n\"#;",
        ];
        for source in planted {
            assert!(
                !retired_proof_uses("crates/sdk/src/lib.rs", source).is_empty(),
                "{source}"
            );
            assert!(
                retired_proof_uses("crates/proto/src/challenge.rs", source).is_empty(),
                "allowed file: {source}"
            );
        }
        // Corpus that must pass: comments naming the string in backticks.
        for fine in [
            "// the retired `pigeon.mailbox-get.v1` layout",
            "/// `pigeon_proto::challenge::get_proof_message`",
            "let d = b\"pigeon.mailbox-read.v1\";",
        ] {
            assert!(
                retired_proof_uses("crates/sdk/src/lib.rs", fine).is_empty(),
                "{fine}"
            );
        }
    }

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
    /// Pigeon generates (ADR 0012 section 4 card PQ-15).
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

    // Enforcement: the code and the spec cannot drift from the lists.

    #[test]
    fn every_pigeon_literal_in_the_workspace_is_registered() {
        let registered: Vec<String> = registered_strings().into_iter().map(|(s, _)| s).collect();
        let unregistered: Vec<_> = workspace_literals()
            .into_iter()
            .filter(|(_, literal)| !registered.contains(literal))
            .collect();
        assert!(
            unregistered.is_empty(),
            "register these in signing_domains.rs and the spec §3.13.10 table: {unregistered:?}"
        );
    }

    #[test]
    fn every_registered_string_is_still_found_in_the_code() {
        let literals = workspace_literals();
        for (string, _) in registered_strings() {
            if DESIGNED_NOT_YET_IN_CODE.contains(&string.as_str()) {
                continue;
            }
            assert!(
                literals.iter().any(|(_, literal)| *literal == string),
                "`{string}` is registered but no longer in the code; the scan may be blind"
            );
        }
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

    #[test]
    fn no_designed_string_is_in_the_code_yet() {
        let found: Vec<_> = workspace_literals()
            .into_iter()
            .filter(|(_, literal)| DESIGNED_NOT_YET_IN_CODE.contains(&literal.as_str()))
            .collect();
        assert!(
            found.is_empty(),
            "now in the code: take these off DESIGNED_NOT_YET_IN_CODE and fix the spec \"Defined in\" cell: {found:?}"
        );
    }

    #[test]
    fn every_signing_domain_is_defined_in_pigeon_proto() {
        let literals = workspace_literals();
        for domain in all_signing_domains() {
            let domain = String::from_utf8_lossy(domain);
            if DESIGNED_NOT_YET_IN_CODE.contains(&domain.as_ref()) {
                continue;
            }
            assert!(
                literals
                    .iter()
                    .any(|(path, literal)| path.starts_with("crates/proto/src/")
                        && *literal == domain),
                "`{domain}` is not written in crates/proto/src"
            );
        }
    }

    #[test]
    fn the_scan_reads_the_known_definitions() {
        let literals = workspace_literals();
        for (path, string) in [
            ("crates/proto/src/challenge.rs", "pigeon.mailbox-get.v1"),
            (
                "crates/proto/src/challenge.rs",
                "pigeon.mailbox-register.v1",
            ),
            ("crates/crypto/src/derive.rs", "pigeon.identity.v1"),
            ("crates/crypto/src/account.rs", "pigeon.account-id.v1"),
        ] {
            assert!(
                literals.contains(&(path.to_owned(), string.to_owned())),
                "the scan did not find `{string}` in {path}"
            );
        }
    }

    #[test]
    fn the_spec_registry_matches_the_code() {
        let markdown = fs::read_to_string(workspace_root().join(SPEC_PATH)).unwrap();
        let rows = parse_registry_table(&markdown).unwrap();
        let registered = registered_strings();
        for row in &rows {
            assert_eq!(
                row.bytes,
                row.string.len(),
                "byte count of `{}` in the spec",
                row.string
            );
            assert!(
                registered.contains(&(row.string.clone(), row.kind)),
                "spec row {row:?} is not in the lists (or has another kind)"
            );
        }
        for (string, kind) in &registered {
            assert!(
                rows.iter()
                    .any(|row| row.string == *string && row.kind == *kind),
                "`{string}` ({kind:?}) is registered but has no spec row"
            );
        }
    }

    #[test]
    fn the_spec_marks_exactly_the_designed_strings_as_not_yet_in_code() {
        let markdown = fs::read_to_string(workspace_root().join(SPEC_PATH)).unwrap();
        for row in parse_registry_table(&markdown).unwrap() {
            let designed = DESIGNED_NOT_YET_IN_CODE.contains(&row.string.as_str());
            assert_eq!(
                row.defined_in.starts_with(NOT_YET_IN_CODE),
                designed,
                "spec \"Defined in\" cell of `{}`: {}",
                row.string,
                row.defined_in
            );
        }
    }

    // Planted-bug controls for the scanner.

    #[test]
    fn the_scanner_finds_byte_and_str_literals_several_per_line() {
        let source =
            r#"const A: &[u8] = b"pigeon.a.v1"; let b = ("pigeon.b.v1", "x", "pigeon.c.v1");"#;
        assert_eq!(
            pigeon_literals(source),
            ["pigeon.a.v1", "pigeon.b.v1", "pigeon.c.v1"]
        );
    }

    #[test]
    fn the_scanner_skips_comment_lines_but_not_code_after_indentation() {
        let source =
            "/// \"pigeon.doc.v1\"\n    // \"pigeon.comment.v1\"\n    let x = b\"pigeon.code.v1\";";
        assert_eq!(pigeon_literals(source), ["pigeon.code.v1"]);
    }

    #[test]
    fn the_scanner_ignores_paths_that_contain_pigeon() {
        let source = r#"include!(concat!(env!("OUT_DIR"), "/pigeon.mailbox.v1.rs"));"#;
        assert_eq!(pigeon_literals(source), Vec::<String>::new());
    }

    #[test]
    fn the_scanner_reports_an_unterminated_literal() {
        assert_eq!(
            pigeon_literals("let x = b\"pigeon.open.v1"),
            ["pigeon.open.v1"]
        );
    }

    #[test]
    fn the_walk_skips_output_dirs_only_at_a_crate_root() {
        let root = std::env::temp_dir().join(format!("pigeon-ps131-walk-{}", std::process::id()));
        let crate_dir = root.join("crate");
        let files = [
            ("crate/Cargo.toml", ""),
            (
                "crate/src/target/mod.rs",
                "const X: &[u8] = b\"pigeon.x.v1\";",
            ),
            (
                "crate/src/node_modules/lib.rs",
                "const Y: &[u8] = b\"pigeon.y.v1\";",
            ),
            ("crate/target/foo.rs", "const Z: &[u8] = b\"pigeon.z.v1\";"),
            ("crate/node_modules/dep.rs", ""),
            ("crate/.hidden/h.rs", ""),
        ];
        for (relative, contents) in files {
            let path = root.join(relative);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, contents).unwrap();
        }
        let found: Vec<String> = rust_files(&crate_dir)
            .iter()
            .map(|path| {
                path.strip_prefix(&root)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        let literals =
            pigeon_literals(&fs::read_to_string(crate_dir.join("src/target/mod.rs")).unwrap());
        fs::remove_dir_all(&root).unwrap();
        assert_eq!(
            found,
            ["crate/src/node_modules/lib.rs", "crate/src/target/mod.rs"]
        );
        assert_eq!(literals, ["pigeon.x.v1"]);
    }

    // Planted-bug controls for the registry parser.

    fn registry_table(rows: &str) -> String {
        format!(
            "text\n{REGISTRY_TABLE_START}\n| String | Bytes | Kind | Input | Defined in | Use |\n|---|---|---|---|---|---|\n{rows}{REGISTRY_TABLE_END}\n"
        )
    }

    #[test]
    fn the_registry_parser_reads_rows() {
        let rows = parse_registry_table(&registry_table(
            "| `pigeon.a.v1` | 11 | HKDF info | i | d | x |\n| `pigeon.b.v1` | 11 | signing domain (device auth key) | i | not yet in code (PS-1) | y \\|\\| z |\n",
        ))
        .unwrap();
        assert_eq!(
            rows,
            [
                RegistryRow {
                    string: "pigeon.a.v1".to_owned(),
                    bytes: 11,
                    kind: Kind::HkdfInfo,
                    defined_in: "d".to_owned(),
                },
                RegistryRow {
                    string: "pigeon.b.v1".to_owned(),
                    bytes: 11,
                    kind: Kind::SigningDomain,
                    defined_in: "not yet in code (PS-1)".to_owned(),
                },
            ]
        );
    }

    #[test]
    fn the_registry_parser_fails_loudly_on_malformed_input() {
        let one_row = "| `pigeon.a.v1` | 11 | HKDF info | i | d | x |\n";
        let cases = [
            ("no markers", "no table here".to_owned()),
            (
                "start marker twice",
                format!("{REGISTRY_TABLE_START}\n{}", registry_table(one_row)),
            ),
            (
                "end marker twice",
                format!("{}{REGISTRY_TABLE_END}\n", registry_table(one_row)),
            ),
            (
                "markers swapped",
                format!("{REGISTRY_TABLE_END}\n{one_row}{REGISTRY_TABLE_START}\n"),
            ),
            ("empty table", registry_table("")),
            (
                "unknown kind",
                registry_table("| `pigeon.a.v1` | 11 | signing key | i | d | x |\n"),
            ),
            (
                "no backticks",
                registry_table("| pigeon.a.v1 | 11 | HKDF info | i | d | x |\n"),
            ),
            (
                "not a pigeon string",
                registry_table("| `other.a.v1` | 11 | HKDF info | i | d | x |\n"),
            ),
            (
                "byte count not a number",
                registry_table("| `pigeon.a.v1` | eleven | HKDF info | i | d | x |\n"),
            ),
            ("too few cells", registry_table("| `pigeon.a.v1` | 11 |\n")),
            (
                "no \"Defined in\" cell",
                registry_table("| `pigeon.a.v1` | 11 | HKDF info | i |\n"),
            ),
            ("prose inside the table", registry_table("a sentence\n")),
            (
                "duplicate row",
                registry_table(&format!("{one_row}{one_row}")),
            ),
        ];
        for (name, markdown) in cases {
            assert!(
                parse_registry_table(&markdown).is_err(),
                "{name} was accepted"
            );
        }
    }
}
