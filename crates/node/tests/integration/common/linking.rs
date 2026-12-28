// SPDX-License-Identifier: AGPL-3.0-only
//! Helpers of the device-linking tests: a real
//! `TemporaryIdentity` with the bundle it signed, the requests of §2.5 against
//! an [`IntroNode`], and the byte-level edits a forgery needs.
//!
//! Every bundle is signed by `sign_linking_bundle`; a forgery splices real
//! signatures of a second identity or edits bytes of a real bundle. There is no
//! stub verifier and no hand-made signature anywhere.
#![allow(dead_code, reason = "each test binary uses a subset")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::intro_node::{INTRO_BLOB_BYTES, IntroNode, denied};
use libp2p::PeerId;
use pigeon_crypto::{
    device::DeviceId,
    device_auth::{DeviceAuthKey, DeviceAuthPublicKey},
    identity_records::linking_bundle::{
        bundle::LinkingBundle,
        temporary::{TemporaryIdentity, sign_linking_bundle},
        verified::{LINKING_DEVICE_ID, VerifiedLinkingBundle},
    },
    intro_queue_key::intro_queue_key,
    intro_read_proof::IntroReadProof,
    registration_id::RegistrationId,
};
use pigeon_node::{
    challenge::{ChallengeBook, ChallengeLimits},
    connection_gate::SourcePrefix,
    linking::{
        LinkingLimits, LinkingMode, LinkingParts, LinkingService, StoredAccounts,
        StoredAccountsError,
    },
};
use pigeon_platform::clock::{Clock as _, ManualClock};
use pigeon_proto::{
    challenge::ChallengeNonce,
    mailbox_v1::{
        ChallengeRequest, CloseLinking, FetchLinkingBundle, INTRO_READ_DOMAIN, IntroQueueKey,
        IntroTicket, LinkingBundleBytes, PutIntro, ReadIntro, Request, ReserveIntro, Response,
        limits::{ACCOUNT_ID_BYTES, INTRO_TICKET_BYTES, LINKING_BUNDLE_BYTES},
    },
};
use std::time::{Duration, UNIX_EPOCH};

/// Offsets of the fixed layout of ADR 0025 §2.2 in the 1 881-byte bundle.
pub const VERSION_AT: usize = 0;
/// `identity_public_key`, 33 bytes.
pub const IDENTITY_AT: usize = 1;
/// `device_auth_public_key`, 33 bytes.
pub const DEVICE_AT: usize = 34;
/// `registration_id`, big-endian `u32`.
pub const REGISTRATION_ID_AT: usize = 67;
/// `signed_prekey`, 33 bytes.
pub const SIGNED_PREKEY_AT: usize = 75;
/// `signed_prekey_signature`.
pub const SIGNED_PREKEY_SIGNATURE_AT: usize = 108;
/// `kyber_prekey`, type byte `0x0A` (ML-KEM-1024) and 1 568 bytes.
pub const KYBER_PREKEY_AT: usize = 176;
/// `kyber_prekey_signature`.
pub const KYBER_PREKEY_SIGNATURE_AT: usize = 1_745;
/// `created_at_ms`, big-endian `u64`.
pub const CREATED_AT_AT: usize = 1_809;
/// `bundle_signature`.
pub const BUNDLE_SIGNATURE_AT: usize = 1_817;
/// Length of every `XEdDSA` signature of the layout.
pub const SIGNATURE_LEN: usize = 64;
const _: () = assert!(BUNDLE_SIGNATURE_AT + SIGNATURE_LEN == LINKING_BUNDLE_BYTES);

/// The three signature fields of a bundle, in the order a node verifies them
/// (ADR 0025 §2.6.1 step 12).
pub const SIGNATURE_FIELDS: [usize; 3] = [
    BUNDLE_SIGNATURE_AT,
    SIGNED_PREKEY_SIGNATURE_AT,
    KYBER_PREKEY_SIGNATURE_AT,
];

/// The three curve keys of a bundle: identity, device authentication, signed
/// prekey.
pub const CURVE_KEY_FIELDS: [usize; 3] = [IDENTITY_AT, DEVICE_AT, SIGNED_PREKEY_AT];

/// `W`, the `created_at_ms` window of ADR 0025 §2.6.1 step 4.
pub const CREATED_AT_WINDOW_MS: u64 = 300_000;
/// The invitation window of ADR 0025 §2.6.3.
pub const INVITATION_WINDOW_MS: u64 = 120_000;
/// The invitation window and the delivery grace of ADR 0025 §2.6.3 (LV1).
pub const LIFETIME_MS: u64 = 180_000;

/// The order of the Ed25519 base point, little-endian (RFC 8032): the amount a
/// malleated scalar `s + L` is shifted by.
const GROUP_ORDER_LE: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
];

/// The values of one linking invitation: the temporary identity and the bundle
/// it signed (ADR 0025 §2.1, §2.3). A node never stores the identity.
pub struct Invitation {
    pub temporary: TemporaryIdentity,
    pub bundle: VerifiedLinkingBundle,
}

impl Invitation {
    /// An invitation stamped `created_at_ms`, made with the clock the node
    /// under test reads.
    pub fn at(clock: &ManualClock, created_at_ms: u64) -> Self {
        let temporary = TemporaryIdentity::generate(clock).unwrap();
        let bundle = sign_linking_bundle(&temporary, created_at_ms).unwrap();
        Self::planted(temporary, bundle)
    }

    /// The invitation, with every value that must never be logged registered
    /// with the log watch: the account, the queue key, the
    /// identity key, the device key and the signed fields of the bundle.
    fn planted(temporary: TemporaryIdentity, bundle: VerifiedLinkingBundle) -> Self {
        let invitation = Self { temporary, bundle };
        let bytes = invitation.bytes();
        let watch = super::log_watch::plant_bytes;
        watch("temporary account id", &invitation.temporary_id());
        watch("temporary queue key", invitation.queue_key().as_bytes());
        watch("bundle head", bytes);
        watch("temporary identity key", &bytes[IDENTITY_AT..DEVICE_AT]);
        watch(
            "temporary device key",
            &bytes[DEVICE_AT..REGISTRATION_ID_AT],
        );
        watch(
            "signed prekey",
            &bytes[SIGNED_PREKEY_AT..SIGNED_PREKEY_SIGNATURE_AT],
        );
        watch(
            "kyber prekey",
            &bytes[KYBER_PREKEY_AT..KYBER_PREKEY_SIGNATURE_AT],
        );
        watch("bundle signature", &bytes[BUNDLE_SIGNATURE_AT..]);
        invitation
    }

    /// An invitation stamped with the node's own time.
    pub fn now(node: &IntroNode) -> Self {
        Self::at(node.clock.as_ref(), now_ms(node))
    }

    /// An invitation whose registration id is `registration_id`, signed for
    /// real.
    pub fn with_registration_id(node: &IntroNode, registration_id: u32) -> Self {
        let registration_id = RegistrationId::new(registration_id).unwrap();
        let temporary =
            TemporaryIdentity::generate_with_registration_id(node.clock.as_ref(), registration_id)
                .unwrap();
        let bundle = sign_linking_bundle(&temporary, now_ms(node)).unwrap();
        Self::planted(temporary, bundle)
    }

    /// The same temporary identity signing again at `created_at_ms`: other
    /// bytes for the same account.
    pub fn resigned_at(&self, created_at_ms: u64) -> [u8; LINKING_BUNDLE_BYTES] {
        *sign_linking_bundle(&self.temporary, created_at_ms)
            .unwrap()
            .as_bytes()
    }

    /// The temporary id: the classical-only hash of the identity key (spec
    /// section 3.13.7), derived from the key and never read from the bundle
    /// (ADR 0025 §2.6.1 step 8). It fills the `account_id` field of the
    /// linking requests, and is never an `AccountId`.
    pub fn temporary_id(&self) -> [u8; ACCOUNT_ID_BYTES] {
        *self.temporary.temporary_id().as_bytes()
    }

    /// The 1 881 bundle bytes as published (ADR 0025 §2.2).
    pub fn bytes(&self) -> &[u8; LINKING_BUNDLE_BYTES] {
        self.bundle.as_bytes()
    }

    /// The queue key of the temporary intro queue (ADR 0025 §2.6.2).
    pub fn queue_key(&self) -> IntroQueueKey {
        queue_key(&self.temporary_id())
    }
}

/// The node's clock in milliseconds since the Unix epoch.
pub fn now_ms(node: &IntroNode) -> u64 {
    let since_epoch = node.clock.now().duration_since(UNIX_EPOCH).unwrap();
    u64::try_from(since_epoch.as_millis()).unwrap()
}

/// Moves the node's clock forward by `millis`.
pub fn advance_ms(node: &IntroNode, millis: u64) {
    node.clock.advance(Duration::from_millis(millis));
}

/// The queue key of device 1 of `account_id` (ADR 0021 §2.7).
pub fn queue_key(account_id: &[u8; ACCOUNT_ID_BYTES]) -> IntroQueueKey {
    intro_queue_key(account_id, LINKING_DEVICE_ID)
}

/// `PublishLinkingBundle` with exactly `bytes`, from the test prefix.
pub fn publish(node: &IntroNode, bytes: &[u8; LINKING_BUNDLE_BYTES]) -> Response {
    publish_from(node, Some(SourcePrefix::V4(7)), bytes)
}

/// `PublishLinkingBundle` from `source`.
pub fn publish_from(
    node: &IntroNode,
    source: Option<SourcePrefix>,
    bytes: &[u8; LINKING_BUNDLE_BYTES],
) -> Response {
    let request = Request::PublishLinkingBundle(LinkingBundleBytes::new(*bytes));
    node.handle_from(&PeerId::random(), source, &request)
}

/// `FetchLinkingBundle` for `account_id` (ADR 0025 §2.6.4).
pub fn fetch(node: &IntroNode, account_id: &[u8; ACCOUNT_ID_BYTES]) -> Response {
    let request = Request::FetchLinkingBundle(FetchLinkingBundle {
        account_id: *account_id,
    });
    node.handle(&PeerId::random(), &request)
}

/// The bundle the node serves for `account_id`; panics when it serves none.
pub fn fetched_bundle(node: &IntroNode, account_id: &[u8; ACCOUNT_ID_BYTES]) -> LinkingBundleBytes {
    match fetch(node, account_id) {
        Response::FetchLinkingBundle { bundle } => bundle,
        other => panic!("no bundle: {other:?}"),
    }
}

/// `ReserveIntro` for device `device_id` of `account_id`.
pub fn reserve_device(
    node: &IntroNode,
    account_id: &[u8; ACCOUNT_ID_BYTES],
    device_id: u8,
) -> Response {
    let request = Request::ReserveIntro(ReserveIntro {
        account_id: *account_id,
        device_id,
    });
    node.handle(&PeerId::random(), &request)
}

/// `ReserveIntro` for the temporary device of `account_id`.
pub fn reserve(node: &IntroNode, account_id: &[u8; ACCOUNT_ID_BYTES]) -> Response {
    reserve_device(node, account_id, LINKING_DEVICE_ID)
}

/// `PutIntro` of device `device_id` of `account_id` with a ticket no
/// reservation issued: the queue decides, not the ticket.
pub fn put_device(
    node: &IntroNode,
    account_id: &[u8; ACCOUNT_ID_BYTES],
    device_id: u8,
) -> Response {
    let request = Request::PutIntro(PutIntro {
        account_id: *account_id,
        device_id,
        ticket: IntroTicket::new([0x5A; INTRO_TICKET_BYTES]),
        blob: vec![0x5A; INTRO_BLOB_BYTES],
    });
    node.handle(&PeerId::random(), &request)
}

/// `PutIntro` of the temporary device with a ticket no reservation issued.
pub fn put(node: &IntroNode, account_id: &[u8; ACCOUNT_ID_BYTES]) -> Response {
    put_device(node, account_id, LINKING_DEVICE_ID)
}

/// One blob into the temporary queue of `account_id` through the real flow:
/// `ReserveIntro`, then `PutIntro` with the ticket it returned.
pub fn deliver_blob(node: &IntroNode, account_id: &[u8; ACCOUNT_ID_BYTES]) -> Response {
    let writer = PeerId::random();
    let request = Request::ReserveIntro(ReserveIntro {
        account_id: *account_id,
        device_id: LINKING_DEVICE_ID,
    });
    let Response::ReserveIntro { ticket } = node.handle(&writer, &request) else {
        return denied();
    };
    let request = Request::PutIntro(PutIntro {
        account_id: *account_id,
        device_id: LINKING_DEVICE_ID,
        ticket,
        blob: vec![0x5A; INTRO_BLOB_BYTES],
    });
    node.handle(&writer, &request)
}

/// The `IntroRead` challenge for the queue of `account_id`, issued to `reader`.
pub fn read_challenge(
    node: &IntroNode,
    reader: &PeerId,
    account_id: &[u8; ACCOUNT_ID_BYTES],
) -> ChallengeNonce {
    let request = Request::Challenge(ChallengeRequest::IntroRead(queue_key(account_id)));
    match node.handle(reader, &request) {
        Response::Challenge { nonce } => nonce,
        other => panic!("no challenge: {other:?}"),
    }
}

/// `ReadIntro` of the temporary queue of `invitation`, with a fresh challenge
/// and the valid read proof of its own temporary device key.
pub fn read(node: &IntroNode, invitation: &Invitation) -> Response {
    let reader = PeerId::random();
    let account_id = invitation.temporary_id();
    let nonce = read_challenge(node, &reader, &account_id);
    let proof = invitation
        .temporary
        .sign_intro_read(&node.peer.to_bytes(), &nonce)
        .unwrap();
    read_with(node, &reader, &account_id, *proof.as_bytes(), nonce)
}

/// `ReadIntro` of device 1 of `account_id` with the given proof and nonce.
pub fn read_with(
    node: &IntroNode,
    reader: &PeerId,
    account_id: &[u8; ACCOUNT_ID_BYTES],
    auth_proof: [u8; SIGNATURE_LEN],
    challenge_nonce: ChallengeNonce,
) -> Response {
    let request = Request::ReadIntro(ReadIntro {
        account_id: *account_id,
        device_id: LINKING_DEVICE_ID,
        auth_proof,
        challenge_nonce,
    });
    node.handle(reader, &request)
}

/// The blobs a `ReadIntro` returned; panics on anything else.
pub fn blobs_of(response: &Response) -> usize {
    match response {
        Response::ReadIntro { blobs, .. } => blobs.len(),
        other => panic!("not a read: {other:?}"),
    }
}

/// The `LinkingClose` challenge for `account_id`, issued to `requester`.
pub fn close_challenge(
    node: &IntroNode,
    requester: &PeerId,
    account_id: &[u8; ACCOUNT_ID_BYTES],
) -> ChallengeNonce {
    let request = Request::Challenge(ChallengeRequest::LinkingClose(queue_key(account_id)));
    match node.handle(requester, &request) {
        Response::Challenge { nonce } => nonce,
        other => panic!("no close challenge: {other:?}"),
    }
}

/// `CloseLinking` as `requester`.
pub fn close_as(
    node: &IntroNode,
    requester: &PeerId,
    account_id: &[u8; ACCOUNT_ID_BYTES],
    auth_proof: [u8; SIGNATURE_LEN],
    challenge_nonce: ChallengeNonce,
) -> Response {
    let request = Request::CloseLinking(CloseLinking {
        account_id: *account_id,
        auth_proof,
        challenge_nonce,
    });
    node.handle(requester, &request)
}

/// The honest close of `invitation`: a challenge, the node-bound proof of the
/// temporary device key, `CloseLinking`.
pub fn close(node: &IntroNode, invitation: &Invitation) -> Response {
    let requester = PeerId::random();
    let account_id = invitation.temporary_id();
    let nonce = close_challenge(node, &requester, &account_id);
    let proof = invitation
        .temporary
        .sign_linking_close(&node.peer.to_bytes(), &nonce)
        .unwrap();
    close_as(node, &requester, &account_id, *proof.as_bytes(), nonce)
}

/// The no-binding checks of the case list (NB): after a refused publish no
/// queue is bound and no bundle is stored, so fetch, reserve, put and a read
/// with a valid proof are all `DENIED` (ADR 0021 §2.7, ADR 0025 §2.6.2).
pub fn assert_nothing_bound(node: &IntroNode, invitation: &Invitation) {
    let account_id = invitation.temporary_id();
    assert_eq!(fetch(node, &account_id), denied(), "fetch");
    assert_eq!(reserve(node, &account_id), denied(), "reserve");
    assert_eq!(put(node, &account_id), denied(), "put");
    assert_eq!(read(node, invitation), denied(), "read");
}

/// The bytes of `victim` with the 64 bytes at `at` replaced by the same field
/// of `forger`: a real signature of another temporary identity.
pub fn splice(
    victim: &[u8; LINKING_BUNDLE_BYTES],
    forger: &[u8; LINKING_BUNDLE_BYTES],
    at: usize,
) -> [u8; LINKING_BUNDLE_BYTES] {
    let mut out = *victim;
    out[at..at + SIGNATURE_LEN].copy_from_slice(&forger[at..at + SIGNATURE_LEN]);
    out
}

/// The bytes of `bundle` with `registration_id` written big-endian. The
/// signature no longer covers the new value.
pub fn with_registration_id_bytes(
    bundle: &[u8; LINKING_BUNDLE_BYTES],
    registration_id: u32,
) -> [u8; LINKING_BUNDLE_BYTES] {
    let mut out = *bundle;
    out[REGISTRATION_ID_AT..REGISTRATION_ID_AT + 4].copy_from_slice(&registration_id.to_be_bytes());
    out
}

/// The bytes of `bundle` with the 32 bytes of the curve key at `at` (after its
/// type byte) replaced by `point`.
pub fn with_curve_point(
    bundle: &[u8; LINKING_BUNDLE_BYTES],
    at: usize,
    point: [u8; 32],
) -> [u8; LINKING_BUNDLE_BYTES] {
    let mut out = *bundle;
    out[at + 1..at + 33].copy_from_slice(&point);
    out
}

/// The bytes of `bundle` with the byte at `at` replaced by `value`.
pub fn with_byte(
    bundle: &[u8; LINKING_BUNDLE_BYTES],
    at: usize,
    value: u8,
) -> [u8; LINKING_BUNDLE_BYTES] {
    let mut out = *bundle;
    out[at] = value;
    out
}

/// The bytes of `bundle` with the scalar of the signature at `at` replaced by
/// `s + L`: the same point equation, a non-canonical scalar (RFC 8032 §5.1.7
/// requires `s < L`). The sign bit `XEdDSA` keeps in the top bit of the last
/// byte is left as it was.
pub fn with_malleated_scalar(
    bundle: &[u8; LINKING_BUNDLE_BYTES],
    at: usize,
) -> [u8; LINKING_BUNDLE_BYTES] {
    let mut out = *bundle;
    let scalar = &mut out[at + 32..at + 64];
    let sign_bit = scalar[31] & 0x80;
    scalar[31] &= 0x7F;
    let mut carry = 0_u16;
    for (byte, order_byte) in scalar.iter_mut().zip(GROUP_ORDER_LE) {
        let sum = u16::from(*byte) + u16::from(order_byte) + carry;
        *byte = u8::try_from(sum & 0xFF).unwrap();
        carry = sum >> 8;
    }
    assert_eq!(scalar[31] & 0x80, 0, "s + L stays below 2^255");
    scalar[31] |= sign_bit;
    out
}

/// A protobuf length-delimited field `number` holding `bytes`, with the
/// shortest length varint.
pub fn field(number: u8, bytes: &[u8]) -> Vec<u8> {
    let mut out = vec![(number << 3) | 2];
    let mut len = bytes.len();
    while len >= 0x80 {
        out.push(u8::try_from(len & 0x7F).unwrap() | 0x80);
        len >>= 7;
    }
    out.push(u8::try_from(len).unwrap());
    out.extend_from_slice(bytes);
    out
}

/// An encoded `MailboxRequest { publish_linking_bundle }` whose bundle field
/// holds `bundle`, whatever its length (`mailbox_v1.proto`, ADR 0025 §2.5).
pub fn raw_publish(bundle: &[u8]) -> Vec<u8> {
    field(8, &field(1, bundle))
}

/// An encoded `MailboxRequest { fetch_linking_bundle }`.
pub fn raw_fetch(account_id: &[u8]) -> Vec<u8> {
    field(9, &field(1, account_id))
}

/// An encoded `MailboxRequest { close_linking }`.
pub fn raw_close(account_id: &[u8], auth_proof: &[u8], nonce: &[u8]) -> Vec<u8> {
    let mut body = field(1, account_id);
    body.extend(field(2, auth_proof));
    body.extend(field(3, nonce));
    field(10, &body)
}

/// An encoded `MailboxRequest { challenge }` for a raw purpose number and
/// subject.
pub fn raw_challenge(purpose: u8, subject: &[u8]) -> Vec<u8> {
    let mut body = vec![0x08, purpose];
    body.extend(field(2, subject));
    field(3, &body)
}

/// `u = p + 1` for `p = 2^255 - 19`: a non-canonical encoding of the point with
/// `u = 1` (ADR 0001 section 2.9, "x >= p").
pub const NON_CANONICAL_POINT: [u8; 32] = {
    let mut point = [0xFF; 32];
    point[0] = 0xEE;
    point[31] = 0x7F;
    point
};

/// `PublishLinkingBundle` from the prefix `prefix` (IPv4, the whole address).
pub fn publish_as(node: &IntroNode, prefix: u32, bytes: &[u8; LINKING_BUNDLE_BYTES]) -> Response {
    publish_from(node, Some(SourcePrefix::V4(prefix)), bytes)
}

/// One publish that spends one token of `prefix` and nothing else: a real
/// bundle whose identity key was replaced by a non-canonical point, which is
/// `INVALID` at step 7, after the rate (ADR 0025 section 2.6.1 step 6) and
/// before every lookup, cap and signature.
pub fn spend_token(node: &IntroNode, prefix: u32) -> Response {
    let invitation = Invitation::now(node);
    let bytes = with_curve_point(invitation.bytes(), IDENTITY_AT, NON_CANONICAL_POINT);
    publish_as(node, prefix, &bytes)
}

/// Asserts that `prefix` has exactly `tokens` publish tokens left: that many
/// `spend_token` calls are answered `INVALID` (they reach step 7) and the next
/// is `QUOTA_EXCEEDED` (step 6). It spends them.
pub fn assert_tokens_left(node: &IntroNode, prefix: u32, tokens: usize) {
    let invalid = Response::Error(pigeon_proto::mailbox_v1::ErrorCode::Invalid);
    for spent in 0..tokens {
        assert_eq!(
            spend_token(node, prefix),
            invalid,
            "token {} of {tokens}",
            spent + 1
        );
    }
    assert_eq!(
        spend_token(node, prefix),
        Response::Error(pigeon_proto::mailbox_v1::ErrorCode::QuotaExceeded),
        "the bucket must be empty after {tokens} tokens"
    );
}

/// Stores a row in the `IdentityDoc` table of the node's directory for
/// `account_id`, the way a real account's first document would sit there. The
/// row holds the bytes of a real document of another account: the node only
/// asks whether a row exists for this account (ADR 0025 section 2.6.1 step 10),
/// and a temporary identity cannot sign a document for itself (ADR 0025
/// section 2.1), so a row is the one way to stage "a stored `IdentityDoc` for
/// the derived account".
pub fn store_identity_row(node: &IntroNode, account_id: &[u8; ACCOUNT_ID_BYTES]) {
    let record = super::records::Account::alice().doc(1, &[super::records::SERVED_NETWORK]);
    let file = rusqlite::Connection::open(node.data_dir().join("directory.db")).unwrap();
    file.execute(
        "INSERT INTO identity_docs (account_id, record, format) VALUES (?1, ?2, 1)",
        rusqlite::params![account_id.as_slice(), record],
    )
    .unwrap();
}

/// A directory without an `IdentityDoc`: step 10 never refuses, for the tests
/// that build a `LinkingService` by hand and do not look at that step.
pub struct NoStoredAccounts;

impl StoredAccounts for NoStoredAccounts {
    fn has_identity_doc(
        &self,
        _account_id: &[u8; ACCOUNT_ID_BYTES],
    ) -> Result<bool, StoredAccountsError> {
        Ok(false)
    }
}

/// A `LinkingService` built by hand over the real intro queues of `node`, so a
/// test can choose the stored-account lookup and the limits.
pub fn linking_service(
    node: &IntroNode,
    accounts: std::sync::Arc<dyn StoredAccounts>,
    limits: LinkingLimits,
) -> LinkingService {
    linking_service_in(node, LinkingMode::Public, accounts, limits)
}

/// As [`linking_service`], for a node in `mode`.
pub fn linking_service_in(
    node: &IntroNode,
    mode: LinkingMode,
    accounts: std::sync::Arc<dyn StoredAccounts>,
    limits: LinkingLimits,
) -> LinkingService {
    linking_service_with_book(node, mode, accounts, limits).0
}

/// As [`linking_service_in`], with the challenge book the service issues from, so that a test can
/// count what the book holds.
pub fn linking_service_with_book(
    node: &IntroNode,
    mode: LinkingMode,
    accounts: std::sync::Arc<dyn StoredAccounts>,
    limits: LinkingLimits,
) -> (LinkingService, std::sync::Arc<ChallengeBook>) {
    let clock: std::sync::Arc<dyn pigeon_crypto::clock::Clock> = node.clock.clone();
    let challenges = std::sync::Arc::new(
        ChallengeBook::new(
            ChallengeLimits {
                ttl: Duration::from_secs(30),
                max_outstanding: 16,
                max_per_peer: 4,
                max_per_prefix: 4,
                prefixes: pigeon_node::connection_gate::PrefixLengths::new(32, 56).unwrap(),
            },
            clock.clone(),
            crate::common::test_nonce_source(),
        )
        .unwrap(),
    );
    let service = LinkingService::new(LinkingParts {
        clock,
        challenges: challenges.clone(),
        intro: node.intro.clone(),
        window: node.config.write.replay_window().unwrap(),
        mode,
        accounts,
        limits,
    });
    (service, challenges)
}

// --- the life of the temporary queue ---

/// The node settings that lift the publish rate to its ceiling, so a test that
/// counts live slots is never refused for a spent token instead.
pub const ROOMY_RATE: [&str; 4] = [
    "--linking-publish-per-hour",
    "60",
    "--linking-publish-burst",
    "20",
];

/// A fresh invitation published from `prefix`; panics unless the node applied
/// it.
pub fn published_from(node: &IntroNode, prefix: u32) -> Invitation {
    let invitation = Invitation::now(node);
    assert_eq!(
        publish_as(node, prefix, invitation.bytes()),
        Response::PublishLinkingBundle
    );
    invitation
}

/// Whether `prefix` can still publish one more live bundle (and does, taking a
/// slot). Run it on a node with [`ROOMY_RATE`], or a spent token answers like a
/// full prefix.
pub fn takes_a_slot(node: &IntroNode, prefix: u32) -> bool {
    let invitation = Invitation::now(node);
    match publish_as(node, prefix, invitation.bytes()) {
        Response::PublishLinkingBundle => true,
        other => {
            assert_eq!(
                other,
                Response::Error(pigeon_proto::mailbox_v1::ErrorCode::QuotaExceeded)
            );
            false
        }
    }
}

/// How many more live bundles `prefix` can take right now, up to `most`.
pub fn free_slots(node: &IntroNode, prefix: u32, most: usize) -> usize {
    (0..most).take_while(|_| takes_a_slot(node, prefix)).count()
}

/// One blob of the real flow (`ReserveIntro`, then `PutIntro` with its ticket)
/// into the temporary queue of `account_id`, written from the source prefix
/// `writer`.
pub fn deliver_from(
    node: &IntroNode,
    account_id: &[u8; ACCOUNT_ID_BYTES],
    writer: u32,
    blob: Vec<u8>,
) -> Response {
    let peer = PeerId::random();
    let source = Some(SourcePrefix::V4(writer));
    let reserve = Request::ReserveIntro(ReserveIntro {
        account_id: *account_id,
        device_id: LINKING_DEVICE_ID,
    });
    let Response::ReserveIntro { ticket } = node.handle_from(&peer, source, &reserve) else {
        return denied();
    };
    let put = Request::PutIntro(PutIntro {
        account_id: *account_id,
        device_id: LINKING_DEVICE_ID,
        ticket,
        blob,
    });
    node.handle_from(&peer, source, &put)
}

/// The rows `intro.db` holds, read through a second connection to the file on
/// disk (not through the service): the evidence that a delete reached the file.
pub fn stored_intro_rows(node: &IntroNode) -> usize {
    pigeon_node::intro::store::IntroStore::open(&node.data_dir().join("intro.db"))
        .unwrap()
        .usage()
        .unwrap()
        .len()
}

// ----------------------------------------------------------------------
// The temporary account with its witness
//
// A real temporary account for the tests that open a linking queue directly
// (ADR 0025 §2.6.2): a `TemporaryIdentity`, the bundle
// it signed with `sign_linking_bundle`, and the witness that a node holds
// after its own checks, built through `VerifiedLinkingBundle::verify` on the
// parsed bytes exactly as `PublishLinkingBundle` builds it. There is no
// test-only witness constructor and no stub verifier: a witness exists only
// because three real `XEdDSA` signatures verified.
// ----------------------------------------------------------------------

/// The node clock the tests start at, in seconds and milliseconds.
pub const START_SECS: u64 = 1_800_000_000;
pub const START_MS: u64 = START_SECS * 1000;

/// The witness of `bytes`: parse, key forms, derived account, three
/// signatures (`VerifiedLinkingBundle::verify`). Panics on a bundle that does
/// not verify: a test of a forgery asserts the `Err` itself.
pub fn verified(bytes: &[u8; LINKING_BUNDLE_BYTES]) -> VerifiedLinkingBundle {
    VerifiedLinkingBundle::verify(LinkingBundle::parse(bytes).unwrap()).unwrap()
}

/// A temporary account with its identity (to sign reads and closes), the
/// bundle bytes it published and the witness a node derives from them.
pub struct Temporary {
    pub identity: TemporaryIdentity,
    pub bytes: [u8; LINKING_BUNDLE_BYTES],
    pub witness: VerifiedLinkingBundle,
}

impl Temporary {
    /// A fresh account whose bundle is stamped [`START_MS`].
    pub fn new() -> Self {
        Self::at(START_MS)
    }

    /// A fresh account whose bundle is stamped `created_at_ms`.
    pub fn at(created_at_ms: u64) -> Self {
        let clock = ManualClock::at_unix_secs(START_SECS);
        let identity = TemporaryIdentity::generate(&clock).unwrap();
        let bytes = *sign_linking_bundle(&identity, created_at_ms)
            .unwrap()
            .as_bytes();
        let witness = verified(&bytes);
        Self {
            identity,
            bytes,
            witness,
        }
    }

    /// The derived temporary id (spec section 3.13.7), never an `AccountId`.
    pub fn id(&self) -> [u8; ACCOUNT_ID_BYTES] {
        *self.identity.temporary_id().as_bytes()
    }

    /// The bundle as `PublishLinkingBundle` carries it.
    pub fn wire(&self) -> LinkingBundleBytes {
        LinkingBundleBytes::new(self.bytes)
    }

    /// The temporary device key the queue is bound to.
    pub fn device_key(&self) -> DeviceAuthPublicKey {
        *self.witness.device_auth_public_key()
    }

    /// The `ReadIntro` proof of the temporary device key at the node `node`.
    pub fn read_proof(&self, node: &PeerId, nonce: &ChallengeNonce) -> [u8; 64] {
        *self
            .identity
            .sign_intro_read(&node.to_bytes(), nonce)
            .unwrap()
            .as_bytes()
    }

    /// A self-consistent `ReadIntro` proof of device `device_id` of this
    /// temporary id at `node`, signed by `key`, a key the queue is not bound
    /// to: what an attacker who knows the 32 id bytes can make.
    ///
    /// `IntroReadProof::sign` takes an `AccountId` and the temporary signer
    /// holds the temporary key only, so the signed fields are laid out here
    /// (`u8 len(node) || node || id || device || nonce`, ADR 0021 section 2.7)
    /// and signed with `key`. The product verifier then takes the
    /// proof under `key`, so the layout is the product's and the proof is
    /// refused at the node only for its key.
    pub fn foreign_read_proof(
        &self,
        key: &DeviceAuthKey,
        device_id: u8,
        node: &PeerId,
        nonce: &ChallengeNonce,
    ) -> [u8; 64] {
        let node_bytes = node.to_bytes();
        let mut signed = Vec::new();
        signed.push(u8::try_from(node_bytes.len()).unwrap());
        signed.extend_from_slice(&node_bytes);
        signed.extend_from_slice(&self.id());
        signed.push(device_id);
        signed.extend_from_slice(nonce.as_bytes());
        let proof = IntroReadProof::from_bytes(
            key.sign_for_tests(INTRO_READ_DOMAIN, &signed)
                .unwrap()
                .as_bytes(),
        )
        .unwrap();
        proof
            .verify_for_account_bytes(
                &key.public_key().unwrap(),
                &node_bytes,
                &self.id(),
                DeviceId::new(device_id).unwrap(),
                nonce,
            )
            .expect("the layout is the product's");
        *proof.as_bytes()
    }
}
