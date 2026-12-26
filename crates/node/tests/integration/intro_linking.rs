// SPDX-License-Identifier: AGPL-3.0-only
//! `ReadIntro` of a temporary linking queue with the production adapters and
//! real proofs (ADR 0021 section 2.7 "Linking a device"): the proof is
//! checked from the 32 raw account bytes of the request, because a temporary
//! account has no stored `IdentityDoc`.
//!
//! The queue is opened with the witness of a real signed bundle only (ADR 0025
//! section 2.6.2): a `TemporaryIdentity` signs the bundle and the read proofs,
//! and `VerifiedLinkingBundle::verify` makes the witness, as a node does on
//! `PublishLinkingBundle`. The verification key is always the node's own
//! record, the key the linking queue is bound to; the request and the proof
//! never name it. Every refusal below is the same `DENIED`.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::common;

use std::{
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        mpsc::{self, Receiver, Sender},
    },
    thread,
    time::Duration,
};

use common::{
    intro_node::{INTRO_BLOB_BYTES, IntroNode, denied},
    linking::{self as invitations, Invitation, NoStoredAccounts, START_SECS, Temporary},
    raw_v1::RawClient,
    records::{Account, Device},
};
use libp2p::PeerId;
use pigeon_crypto::{
    device::DeviceId,
    device_auth::{DeviceAuthKey, DeviceAuthPublicKey},
    intro_queue_key::intro_queue_key,
    intro_read_proof::IntroReadProof,
};
use pigeon_node::{
    challenge::{ChallengeBook, ChallengeLimits},
    connection_gate::{SourceKeys, SourcePrefix},
    intro::{
        ConfirmOutcome, IntroLimits, IntroPorts, IntroService, IntroSettings, IntroStore,
        PutOutcome, ReadOutcome, Requester, ReserveOutcome,
        adapters::{
            CryptoIntroConfirmVerifier, CryptoIntroQueueKeys, CryptoIntroReadVerifier,
            CryptoLinkingConfirmVerifier,
        },
        blob_name::intro_blob_name,
        ports::{IntroConfirmVerifier, IntroDevices, IntroPortError, IntroReadVerifier},
    },
    linking::{
        LinkingLimits, LinkingMode, LinkingParts, LinkingService, PublishOutcome, PublishRate,
    },
    mailbox_v1::replay::ReplayWindow,
};
use pigeon_platform::clock::ManualClock;
use pigeon_proto::{
    challenge::ChallengeNonce,
    mailbox_v1::{
        ChallengePurpose, ChallengeRequest, ConfirmIntro, ErrorCode, INTRO_CONFIRM_DOMAIN,
        IntroBlobName, IntroBlobNames, IntroQueueKey, IntroTicket, PutIntro, ReadIntro, Request,
        ReserveIntro, Response,
        limits::{ACCOUNT_ID_BYTES, MAX_GET_BLOBS, SIGNATURE_BYTES},
        node_bound_confirm_fields,
    },
};
use rusqlite::Connection;

/// The device id the linking queues of these tests use.
const DEVICE_ID: u8 = 1;

/// A signer of a `ReadIntro` proof: the node it names and the challenge nonce
/// in, the 64 proof bytes out.
type Signer<'a> = &'a dyn Fn(&PeerId, &ChallengeNonce) -> [u8; 64];

fn ticket_of(response: Response) -> IntroTicket {
    match response {
        Response::ReserveIntro { ticket } => ticket,
        other => panic!("no ticket: {other:?}"),
    }
}

fn nonce_of(response: Response) -> ChallengeNonce {
    match response {
        Response::Challenge { nonce } => nonce,
        other => panic!("no challenge: {other:?}"),
    }
}

fn reserve_request(account_id: &[u8; ACCOUNT_ID_BYTES], device_id: u8) -> Request {
    Request::ReserveIntro(ReserveIntro {
        account_id: *account_id,
        device_id,
    })
}

fn put_request(
    account_id: &[u8; ACCOUNT_ID_BYTES],
    device_id: u8,
    ticket: IntroTicket,
    fill: u8,
) -> Request {
    Request::PutIntro(PutIntro {
        account_id: *account_id,
        device_id,
        ticket,
        blob: vec![fill; INTRO_BLOB_BYTES],
    })
}

fn read_challenge_request(account_id: &[u8; ACCOUNT_ID_BYTES], device_id: u8) -> Request {
    Request::Challenge(ChallengeRequest::IntroRead(intro_queue_key(
        account_id, device_id,
    )))
}

fn read_request(
    account_id: &[u8; ACCOUNT_ID_BYTES],
    device_id: u8,
    auth_proof: [u8; 64],
    challenge_nonce: ChallengeNonce,
) -> Request {
    Request::ReadIntro(ReadIntro {
        account_id: *account_id,
        device_id,
        auth_proof,
        challenge_nonce,
    })
}

/// A stranger leaves one blob in the queue of (`account_id`, `DEVICE_ID`).
fn receive(node: &IntroNode, account_id: &[u8; ACCOUNT_ID_BYTES]) {
    let stranger = PeerId::random();
    let ticket = ticket_of(node.handle(&stranger, &reserve_request(account_id, DEVICE_ID)));
    assert_eq!(
        node.handle(&stranger, &put_request(account_id, DEVICE_ID, ticket, 0x5A)),
        Response::PutIntro
    );
}

/// An intro read challenge for the queue of (`account_id`, `device_id`) for `reader`.
fn challenge(
    node: &IntroNode,
    reader: &PeerId,
    account_id: &[u8; ACCOUNT_ID_BYTES],
    device_id: u8,
) -> ChallengeNonce {
    nonce_of(node.handle(reader, &read_challenge_request(account_id, device_id)))
}

/// Reads the queue of (`queue_account`, `device_id`) with the proof `signer`
/// makes, on a fresh challenge for that queue.
fn read_as(
    node: &IntroNode,
    queue_account: &[u8; ACCOUNT_ID_BYTES],
    device_id: u8,
    signer: Signer<'_>,
) -> Response {
    let reader = PeerId::random();
    let nonce = challenge(node, &reader, queue_account, device_id);
    let proof = signer(&node.peer, &nonce);
    node.handle(
        &reader,
        &read_request(queue_account, device_id, proof, nonce),
    )
}

/// The honest read of a temporary account's own queue.
fn read_honest(node: &IntroNode, temporary: &Temporary) -> Response {
    read_as(node, &temporary.id(), DEVICE_ID, &|peer, nonce| {
        temporary.read_proof(peer, nonce)
    })
}

fn blob_count(response: &Response) -> usize {
    match response {
        Response::ReadIntro { blobs, .. } => blobs.len(),
        other => panic!("no blobs: {other:?}"),
    }
}

#[test]
fn a_linking_queue_is_read_with_a_valid_proof_of_the_temporary_device_key() {
    let node = IntroNode::new(&[]);
    let linking = Temporary::new();
    node.intro.open_linking_queue(&linking.witness);
    receive(&node, &linking.id());
    assert_eq!(
        read_honest(&node, &linking),
        Response::ReadIntro {
            blobs: vec![vec![0x5A; INTRO_BLOB_BYTES]],
            names: vec![intro_blob_name(&[0x5A; INTRO_BLOB_BYTES])],
        }
    );
}

#[test]
fn a_proof_by_another_key_is_denied_and_the_honest_one_is_not() {
    let node = IntroNode::new(&[]);
    let linking = Temporary::new();
    node.intro.open_linking_queue(&linking.witness);
    receive(&node, &linking.id());
    // A self-consistent proof of a key the queue is not bound to: the key is
    // never taken from the proof.
    let attacker = DeviceAuthKey::generate_for_tests().unwrap();
    assert_eq!(
        read_as(&node, &linking.id(), DEVICE_ID, &|peer, nonce| {
            linking.foreign_read_proof(&attacker, DEVICE_ID, peer, nonce)
        }),
        denied()
    );
    // Control: the refusal above was the key, not the setup.
    assert_eq!(blob_count(&read_honest(&node, &linking)), 1);
}

#[test]
fn a_stranger_key_signing_other_account_bytes_is_denied() {
    // Only the key check is covered here (a stranger key). The account-bytes
    // property itself is
    // `the_verifier_refuses_other_account_bytes_keys_nodes_devices_nonces_and_bits`
    // below: the temporary key cannot sign for another account.
    let node = IntroNode::new(&[]);
    let linking = Temporary::new();
    node.intro.open_linking_queue(&linking.witness);
    receive(&node, &linking.id());
    // A self-consistent proof for alice's account bytes while the request names
    // the linking account. The temporary key never signs for another account
    // (its type has no such exit), so the signer is a stranger key.
    let (alice, signer) = (Account::alice(), Device::new(DEVICE_ID));
    assert_eq!(
        read_as(&node, &linking.id(), DEVICE_ID, &|peer, nonce| {
            alice.intro_read_proof(&signer, DEVICE_ID, peer, nonce)
        }),
        denied()
    );
}

#[test]
fn a_request_for_other_account_bytes_is_denied_even_with_the_bound_key() {
    let node = IntroNode::new(&[]);
    let linking = Temporary::new();
    node.intro.open_linking_queue(&linking.witness);
    receive(&node, &linking.id());
    // The bound key signs for the linking account and the request names alice:
    // alice has no linking binding and no custodian record on this node.
    assert_eq!(
        read_as(
            &node,
            &Account::alice().account_id_bytes(),
            DEVICE_ID,
            &|peer, nonce| { linking.read_proof(peer, nonce) }
        ),
        denied()
    );
}

#[test]
fn an_account_with_a_valid_self_signature_and_no_binding_is_denied() {
    let node = IntroNode::new(&[]);
    let unbound = Temporary::new();
    // Never opened: the proof verifies under its own key and is still refused,
    // because the node holds no record that names that key.
    assert_eq!(read_honest(&node, &unbound), denied());
}

#[test]
fn a_stranger_key_for_an_unbound_device_id_of_a_bound_account_is_denied() {
    // The bound key at an unbound device id is A25 in `linking/lifecycle.rs`
    // (`the_queue_of_an_account_without_a_binding_or_with_another_device_id_is_denied`).
    let node = IntroNode::new(&[]);
    let linking = Temporary::new();
    node.intro.open_linking_queue(&linking.witness);
    let other_device_id = 2;
    let stranger = DeviceAuthKey::generate_for_tests().unwrap();
    assert_eq!(
        read_as(&node, &linking.id(), other_device_id, &|peer, nonce| {
            linking.foreign_read_proof(&stranger, other_device_id, peer, nonce)
        }),
        denied()
    );
}

#[test]
fn a_closed_linking_queue_is_denied() {
    // The close is the real one: a published bundle, the honest `CloseLinking`.
    let node = IntroNode::new(&[]);
    let invitation = Invitation::now(&node);
    assert_eq!(
        invitations::publish(&node, invitation.bytes()),
        Response::PublishLinkingBundle
    );
    invitations::deliver_blob(&node, &invitation.temporary_id());
    assert_eq!(
        invitations::blobs_of(&invitations::read(&node, &invitation)),
        1
    );
    assert_eq!(
        invitations::close(&node, &invitation),
        Response::CloseLinking
    );
    assert_eq!(invitations::read(&node, &invitation), denied());
}

#[test]
fn the_challenge_of_a_linking_read_is_single_use_for_this_peer_and_purpose() {
    let node = IntroNode::new(&[]);
    let linking = Temporary::new();
    node.intro.open_linking_queue(&linking.witness);
    receive(&node, &linking.id());
    let (owner, thief) = (PeerId::random(), PeerId::random());
    let nonce = challenge(&node, &owner, &linking.id(), DEVICE_ID);
    let proof = linking.read_proof(&node.peer, &nonce);
    let request = read_request(&linking.id(), DEVICE_ID, proof, nonce);
    // Another peer cannot use it and does not burn it.
    assert_eq!(node.handle(&thief, &request), denied());
    assert_eq!(blob_count(&node.handle(&owner, &request)), 1);
    // Replayed: spent.
    assert_eq!(node.handle(&owner, &request), denied());

    // A mailbox read challenge for the same 32 bytes is another purpose.
    let queue_bytes = *intro_queue_key(&linking.id(), DEVICE_ID).as_bytes();
    let mailbox_nonce = nonce_of(node.handle(
        &owner,
        &Request::Challenge(ChallengeRequest::MailboxRead(
            pigeon_proto::mailbox_id::MailboxId::new(queue_bytes),
        )),
    ));
    let proof = linking.read_proof(&node.peer, &mailbox_nonce);
    assert_eq!(
        node.handle(
            &owner,
            &read_request(&linking.id(), DEVICE_ID, proof, mailbox_nonce)
        ),
        denied()
    );
}

#[test]
fn a_proof_for_another_node_is_denied() {
    let node = IntroNode::new(&[]);
    let linking = Temporary::new();
    node.intro.open_linking_queue(&linking.witness);
    assert_eq!(
        read_as(&node, &linking.id(), DEVICE_ID, &|_node, nonce| {
            linking.read_proof(&PeerId::random(), nonce)
        }),
        denied()
    );
}

// The adapter alone, with the real proof of `pigeon-crypto`.

struct SignedRead {
    account: [u8; 32],
    key: DeviceAuthPublicKey,
    nonce: ChallengeNonce,
    proof: [u8; 64],
}

fn signed_read(node_peer: &PeerId) -> SignedRead {
    let account = Account::bob();
    let device = Device::new(DEVICE_ID);
    let nonce = ChallengeNonce::new([9; 32]);
    SignedRead {
        account: account.account_id_bytes(),
        key: device.public_key(),
        proof: account.intro_read_proof(&device, DEVICE_ID, node_peer, &nonce),
        nonce,
    }
}

#[test]
fn the_verifier_accepts_the_raw_account_of_an_account_with_no_identity_document() {
    let peer = PeerId::random();
    let read = signed_read(&peer);
    let verifier = CryptoIntroReadVerifier::new(&peer);
    assert!(verifier.verifies(
        &read.key,
        &read.account,
        DEVICE_ID,
        &read.nonce,
        &read.proof
    ));
}

#[test]
fn the_verifier_refuses_other_account_bytes_keys_nodes_devices_nonces_and_bits() {
    let peer = PeerId::random();
    let read = signed_read(&peer);
    let verifier = CryptoIntroReadVerifier::new(&peer);
    let other_account = [0xEE; 32];
    let mut flipped_account = read.account;
    flipped_account[31] ^= 1;
    let other_key = Device::new(DEVICE_ID).public_key();
    let mut flipped_proof = read.proof;
    flipped_proof[0] ^= 1;
    assert!(!verifier.verifies(
        &read.key,
        &other_account,
        DEVICE_ID,
        &read.nonce,
        &read.proof
    ));
    assert!(!verifier.verifies(
        &read.key,
        &flipped_account,
        DEVICE_ID,
        &read.nonce,
        &read.proof
    ));
    assert!(!verifier.verifies(
        &other_key,
        &read.account,
        DEVICE_ID,
        &read.nonce,
        &read.proof
    ));
    assert!(!verifier.verifies(&read.key, &read.account, 2, &read.nonce, &read.proof));
    assert!(!verifier.verifies(&read.key, &read.account, 0, &read.nonce, &read.proof));
    assert!(!verifier.verifies(
        &read.key,
        &read.account,
        DEVICE_ID,
        &ChallengeNonce::new([8; 32]),
        &read.proof
    ));
    assert!(!verifier.verifies(
        &read.key,
        &read.account,
        DEVICE_ID,
        &read.nonce,
        &flipped_proof
    ));
    // Another node's verifier: the proof is bound to this node's peer id.
    let other_node = CryptoIntroReadVerifier::new(&PeerId::random());
    assert!(!other_node.verifies(
        &read.key,
        &read.account,
        DEVICE_ID,
        &read.nonce,
        &read.proof
    ));
}

#[test]
fn the_verifier_checks_the_same_message_that_the_crypto_proof_signs() {
    // The proof is the one `IntroReadProof::verify_for_account_bytes` accepts
    // for exactly the 32 bytes; the adapter adds nothing and drops nothing.
    let peer = PeerId::random();
    let read = signed_read(&peer);
    let proof = IntroReadProof::from_bytes(&read.proof).unwrap();
    let device_id = DeviceId::new(DEVICE_ID).unwrap();
    assert!(
        proof
            .verify_for_account_bytes(
                &read.key,
                &peer.to_bytes(),
                &read.account,
                device_id,
                &read.nonce
            )
            .is_ok()
    );
    assert!(
        proof
            .verify_for_account_bytes(
                &read.key,
                &peer.to_bytes(),
                &read.account[..31],
                device_id,
                &read.nonce
            )
            .is_err()
    );
}

// The record lookup fails: the service denies.

struct FailingDevices;

impl IntroDevices for FailingDevices {
    fn custodian_key(
        &self,
        _account_id: &[u8; 32],
        _device_id: u8,
    ) -> Result<Option<DeviceAuthPublicKey>, IntroPortError> {
        Err(IntroPortError)
    }
}

#[test]
fn a_failing_custodian_lookup_denies_a_read_whose_proof_is_valid() {
    let clock = Arc::new(ManualClock::at_unix_secs(1_800_000_000));
    let book = Arc::new(
        ChallengeBook::new(
            ChallengeLimits {
                ttl: Duration::from_secs(30),
                max_outstanding: 100,
                max_per_peer: 100,
                max_per_prefix: 100,
                prefixes: pigeon_node::connection_gate::PrefixLengths::new(32, 56).unwrap(),
            },
            clock.clone(),
            crate::common::test_nonce_source(),
        )
        .unwrap(),
    );
    let peer = PeerId::random();
    let service = IntroService::new(
        IntroLimits::new(IntroSettings {
            budget_bytes: 16 * 1024 * 1024,
            linking_reserve_bytes: 1024 * 1024,
            max_blobs_per_queue: 100,
            prefix_queue_divisor: 4,
            expiry_days: 30,
            requester_per_hour: 60,
            requester_burst: 20,
            target_per_hour: 1_000,
            prefix_per_hour: 1_000,
            prefix_burst: 100,
        })
        .unwrap(),
        IntroStore::open_in_memory().unwrap(),
        IntroPorts {
            challenges: book.clone(),
            devices: Arc::new(FailingDevices),
            queue_keys: Arc::new(CryptoIntroQueueKeys),
            verifier: Arc::new(CryptoIntroReadVerifier::new(&peer)),
            confirm_verifier: Arc::new(CryptoLinkingConfirmVerifier::new(&peer)),
            intro_confirm_verifier: Arc::new(CryptoIntroConfirmVerifier::new(&peer)),
            clock,
        },
    )
    .unwrap();

    let account = Account::bob();
    let device = Device::new(DEVICE_ID);
    let reader = PeerId::random();
    let queue = intro_queue_key(&account.account_id_bytes(), DEVICE_ID);
    let nonce = book
        .issue(
            ChallengePurpose::IntroRead,
            queue.as_bytes(),
            &crate::common::asker(&reader),
        )
        .unwrap();
    let request = ReadIntro {
        account_id: account.account_id_bytes(),
        device_id: DEVICE_ID,
        auth_proof: account.intro_read_proof(&device, DEVICE_ID, &peer, &nonce),
        challenge_nonce: nonce,
    };
    assert_eq!(
        service.read(&request, &reader).unwrap(),
        ReadOutcome::Denied
    );
}

// Constant work: a queue with no owner key costs the same
// signature check as a bound queue with a bad proof.

/// No device has this node as custodian: only a linking binding names a key.
struct NoCustodians;

impl IntroDevices for NoCustodians {
    fn custodian_key(
        &self,
        _account_id: &[u8; ACCOUNT_ID_BYTES],
        _device_id: u8,
    ) -> Result<Option<DeviceAuthPublicKey>, IntroPortError> {
        Ok(None)
    }
}

/// The real verifier, which also records the key of every call it makes.
struct CountingVerifier {
    real: CryptoIntroReadVerifier,
    keys_asked: Mutex<Vec<DeviceAuthPublicKey>>,
}

impl CountingVerifier {
    fn asked(&self) -> Vec<DeviceAuthPublicKey> {
        self.keys_asked.lock().unwrap().clone()
    }
}

impl IntroReadVerifier for CountingVerifier {
    fn verifies(
        &self,
        key: &DeviceAuthPublicKey,
        account_id: &[u8; ACCOUNT_ID_BYTES],
        device_id: u8,
        nonce: &ChallengeNonce,
        proof: &[u8; SIGNATURE_BYTES],
    ) -> bool {
        self.keys_asked.lock().unwrap().push(*key);
        self.real.verifies(key, account_id, device_id, nonce, proof)
    }
}

/// A verifier that accepts every proof: a stand-in verify must never admit.
struct AcceptsEverything;

impl IntroReadVerifier for AcceptsEverything {
    fn verifies(
        &self,
        _key: &DeviceAuthPublicKey,
        _account_id: &[u8; ACCOUNT_ID_BYTES],
        _device_id: u8,
        _nonce: &ChallengeNonce,
        _proof: &[u8; SIGNATURE_BYTES],
    ) -> bool {
        true
    }
}

/// A service with no custodian, over `verifier`, and its challenge book.
fn service_without_custodians(
    verifier: Arc<dyn IntroReadVerifier>,
) -> (Arc<IntroService>, Arc<ChallengeBook>) {
    service_over(Arc::new(NoCustodians), verifier)
}

/// A service over `devices` and `verifier`, and its challenge book.
fn service_over(
    devices: Arc<dyn IntroDevices>,
    verifier: Arc<dyn IntroReadVerifier>,
) -> (Arc<IntroService>, Arc<ChallengeBook>) {
    let (service, book, _clock) = service_on_clock(devices, verifier);
    (service, book)
}

/// A service over `devices` and `verifier`, its challenge book and the manual
/// clock both read.
fn service_on_clock(
    devices: Arc<dyn IntroDevices>,
    verifier: Arc<dyn IntroReadVerifier>,
) -> (Arc<IntroService>, Arc<ChallengeBook>, Arc<ManualClock>) {
    service_from(
        devices,
        verifier,
        Arc::new(CryptoIntroConfirmVerifier::new(&PeerId::random())),
        IntroStore::open_in_memory().unwrap(),
    )
}

/// A service over `devices`, `verifier` for reads, `intro_confirm_verifier`
/// for `ConfirmIntro` and `store`, its challenge book and the manual clock
/// both read.
fn service_from(
    devices: Arc<dyn IntroDevices>,
    verifier: Arc<dyn IntroReadVerifier>,
    intro_confirm_verifier: Arc<dyn IntroConfirmVerifier>,
    store: IntroStore,
) -> (Arc<IntroService>, Arc<ChallengeBook>, Arc<ManualClock>) {
    let clock = Arc::new(ManualClock::at_unix_secs(START_SECS));
    let book = Arc::new(
        ChallengeBook::new(
            ChallengeLimits {
                ttl: Duration::from_secs(30),
                max_outstanding: 100,
                max_per_peer: 100,
                max_per_prefix: 100,
                prefixes: pigeon_node::connection_gate::PrefixLengths::new(32, 56).unwrap(),
            },
            clock.clone(),
            crate::common::test_nonce_source(),
        )
        .unwrap(),
    );
    let service = IntroService::new(
        IntroLimits::new(IntroSettings {
            budget_bytes: 16 * 1024 * 1024,
            linking_reserve_bytes: 1024 * 1024,
            max_blobs_per_queue: 100,
            prefix_queue_divisor: 4,
            expiry_days: 30,
            requester_per_hour: 60,
            requester_burst: 20,
            target_per_hour: 1_000,
            prefix_per_hour: 1_000,
            prefix_burst: 100,
        })
        .unwrap(),
        store,
        IntroPorts {
            challenges: book.clone(),
            devices,
            queue_keys: Arc::new(CryptoIntroQueueKeys),
            verifier,
            confirm_verifier: Arc::new(CryptoLinkingConfirmVerifier::new(&PeerId::random())),
            intro_confirm_verifier,
            clock: clock.clone(),
        },
    )
    .unwrap();
    (Arc::new(service), book, clock)
}

/// A `ReadIntro` of (`account_id`, `DEVICE_ID`) by `reader` on a fresh
/// challenge, with the proof `signer` makes for `peer`, the node it names.
fn read_request_signed(
    book: &ChallengeBook,
    reader: &PeerId,
    peer: &PeerId,
    account_id: &[u8; ACCOUNT_ID_BYTES],
    signer: Signer<'_>,
) -> ReadIntro {
    let queue = intro_queue_key(account_id, DEVICE_ID);
    let nonce = book
        .issue(
            ChallengePurpose::IntroRead,
            queue.as_bytes(),
            &crate::common::asker(reader),
        )
        .unwrap();
    ReadIntro {
        account_id: *account_id,
        device_id: DEVICE_ID,
        auth_proof: signer(peer, &nonce),
        challenge_nonce: nonce,
    }
}

/// The honest proof of a temporary account's device key.
fn honest(temporary: &Temporary) -> impl Fn(&PeerId, &ChallengeNonce) -> [u8; 64] + '_ {
    |peer, nonce| temporary.read_proof(peer, nonce)
}

/// The proof of `device` for the stored `account` of the test records.
fn of_stored<'a>(
    account: &'a Account,
    device: &'a Device,
) -> impl Fn(&PeerId, &ChallengeNonce) -> [u8; 64] + 'a {
    |peer, nonce| account.intro_read_proof(device, DEVICE_ID, peer, nonce)
}

fn counting_service() -> (
    Arc<IntroService>,
    Arc<ChallengeBook>,
    Arc<CountingVerifier>,
    PeerId,
) {
    let peer = PeerId::random();
    let verifier = Arc::new(CountingVerifier {
        real: CryptoIntroReadVerifier::new(&peer),
        keys_asked: Mutex::new(Vec::new()),
    });
    let (service, book) = service_without_custodians(verifier.clone());
    (service, book, verifier, peer)
}

#[test]
fn an_unbound_queue_pays_the_same_verify_as_a_bound_queue_with_a_bad_proof() {
    let (service, book, verifier, peer) = counting_service();
    let (bound, unbound) = (Temporary::new(), Account::bob());
    service.open_linking_queue(&bound.witness);
    let reader = PeerId::random();
    let impostor = Device::new(DEVICE_ID);
    let stranger_key = DeviceAuthKey::generate_for_tests().unwrap();

    // Bound queue, proof of a key that is not the bound one.
    let bad = read_request_signed(&book, &reader, &peer, &bound.id(), &|peer, nonce| {
        bound.foreign_read_proof(&stranger_key, DEVICE_ID, peer, nonce)
    });
    assert_eq!(service.read(&bad, &reader).unwrap(), ReadOutcome::Denied);
    let after_bound = verifier.asked();
    assert_eq!(after_bound, [bound.device_key()]);

    // Unbound queue, proof of any key: one verify as well, against a key that
    // is not the bound one, and the same answer.
    let unknown = read_request_signed(
        &book,
        &reader,
        &peer,
        &unbound.account_id_bytes(),
        &of_stored(&unbound, &impostor),
    );
    assert_eq!(
        service.read(&unknown, &reader).unwrap(),
        ReadOutcome::Denied
    );
    let after_unbound = verifier.asked();
    assert_eq!(after_unbound.len(), after_bound.len() + 1);
    let stand_in = after_unbound[1];
    assert_ne!(stand_in, bound.device_key());
    assert_ne!(stand_in, impostor.public_key());
}

#[test]
fn the_stand_in_key_is_one_key_for_every_unbound_queue() {
    // One fixed key per service: a per-request key would be a different
    // (cheaper or dearer) path than the bound one, and would leak nothing less.
    let (service, book, verifier, peer) = counting_service();
    let reader = PeerId::random();
    for account in [Account::alice(), Account::bob()] {
        let signer = Device::new(DEVICE_ID);
        let request = read_request_signed(
            &book,
            &reader,
            &peer,
            &account.account_id_bytes(),
            &of_stored(&account, &signer),
        );
        assert_eq!(
            service.read(&request, &reader).unwrap(),
            ReadOutcome::Denied
        );
    }
    let asked = verifier.asked();
    assert_eq!(asked.len(), 2);
    assert_eq!(asked[0], asked[1]);
}

#[test]
fn an_unbound_queue_is_denied_even_when_the_verifier_accepts_every_proof() {
    // Fail closed: the stand-in verify is paid and its result never admits.
    let (service, book) = service_without_custodians(Arc::new(AcceptsEverything));
    let reader = PeerId::random();
    let (alice, signer) = (Account::alice(), Device::new(DEVICE_ID));
    let request = read_request_signed(
        &book,
        &reader,
        &PeerId::random(),
        &alice.account_id_bytes(),
        &of_stored(&alice, &signer),
    );
    assert_eq!(
        service.read(&request, &reader).unwrap(),
        ReadOutcome::Denied
    );
}

#[test]
fn a_challenge_not_redeemed_is_refused_before_any_verify_on_either_queue() {
    let (service, book, verifier, peer) = counting_service();
    let bound = Temporary::new();
    service.open_linking_queue(&bound.witness);
    let reader = PeerId::random();
    for account_id in [bound.id(), Account::bob().account_id_bytes()] {
        let request = read_request_signed(&book, &reader, &peer, &account_id, &honest(&bound));
        let stranger = PeerId::random();
        // Another peer cannot redeem the challenge; the owner's still can.
        assert_eq!(
            service.read(&request, &stranger).unwrap(),
            ReadOutcome::Denied
        );
    }
    assert_eq!(verifier.asked(), []);
}

#[test]
fn an_honest_proof_on_a_bound_queue_is_still_served_and_paid_once() {
    let (service, book, verifier, peer) = counting_service();
    let bound = Temporary::new();
    service.open_linking_queue(&bound.witness);
    let reader = PeerId::random();
    let request = read_request_signed(&book, &reader, &peer, &bound.id(), &honest(&bound));
    assert_eq!(
        service.read(&request, &reader).unwrap(),
        ReadOutcome::Blobs(Vec::new())
    );
    assert_eq!(verifier.asked(), [bound.device_key()]);
}

// The wire: an account that is not exactly 32 bytes never reaches the check.

/// A protobuf length-delimited field `number` holding `bytes`.
fn field(number: u8, bytes: &[u8]) -> Vec<u8> {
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

/// An encoded `MailboxRequest { read_intro }` (`mailbox_v1.proto`) whose account
/// id is `account`, whatever its length.
fn raw_read_intro(account: &[u8], proof: &[u8; 64], nonce: &ChallengeNonce) -> Vec<u8> {
    let mut inner = field(1, account);
    inner.extend_from_slice(&[0x10, DEVICE_ID]);
    inner.extend(field(3, proof));
    inner.extend(field(4, nonce.as_bytes()));
    field(7, &inner)
}

/// An intro read challenge for `queue`, asked over the raw connection.
async fn ask(client: &mut RawClient, node_peer: PeerId, queue: &IntroQueueKey) -> ChallengeNonce {
    let request = Request::Challenge(ChallengeRequest::IntroRead(*queue))
        .encode()
        .unwrap();
    nonce_of(client.request(node_peer, request).await.unwrap())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_short_or_long_account_is_refused_on_the_wire_and_the_exact_one_is_served() {
    let node = IntroNode::new(&[]);
    let linking = Temporary::new();
    node.intro.open_linking_queue(&linking.witness);
    receive(&node, &linking.id());
    let served = node.serve().await;

    let mut client = RawClient::new();
    let node_peer = client.connect(&served.addr).await;
    let account = linking.id();
    let queue = intro_queue_key(&account, DEVICE_ID);
    let mut longer = account.to_vec();
    longer.push(0);
    for wrong in [&account[..31], &longer[..]] {
        let nonce = ask(&mut client, node_peer, &queue).await;
        let proof = linking.read_proof(&node_peer, &nonce);
        let response = client
            .request(node_peer, raw_read_intro(wrong, &proof, &nonce))
            .await
            .unwrap();
        assert_eq!(
            response,
            Response::Error(ErrorCode::Invalid),
            "{} bytes",
            wrong.len()
        );
    }
    // Control: the exact account with the same kind of proof is served.
    let nonce = ask(&mut client, node_peer, &queue).await;
    let proof = linking.read_proof(&node_peer, &nonce);
    let response = client
        .request(node_peer, raw_read_intro(&account, &proof, &nonce))
        .await
        .unwrap();
    assert_eq!(blob_count(&response), 1);
}

// The verify runs outside the state lock.

/// How long a test waits for something that must happen. A broken lock
/// discipline shows as a timeout here, never as a hung test.
const WAIT: Duration = Duration::from_secs(5);

/// The real verifier, held at its entry until the test lets it go: a slow
/// verify, with the real signature check behind the wait.
struct GatedVerifier {
    real: CryptoIntroReadVerifier,
    entered: Mutex<Sender<()>>,
    release: Mutex<Receiver<()>>,
}

/// The test's side of a [`GatedVerifier`].
struct Gate {
    entered: Receiver<()>,
    release: Sender<()>,
    /// The clock the service and its challenge book read.
    clock: Arc<ManualClock>,
}

impl IntroReadVerifier for GatedVerifier {
    fn verifies(
        &self,
        key: &DeviceAuthPublicKey,
        account_id: &[u8; ACCOUNT_ID_BYTES],
        device_id: u8,
        nonce: &ChallengeNonce,
        proof: &[u8; SIGNATURE_BYTES],
    ) -> bool {
        self.entered.lock().unwrap().send(()).unwrap();
        // A timeout lets a failed test end instead of hanging; the verdict is
        // the real signature check either way.
        let _ = self
            .release
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(30));
        self.real.verifies(key, account_id, device_id, nonce, proof)
    }
}

fn gated_service(
    devices: Arc<dyn IntroDevices>,
) -> (Arc<IntroService>, Arc<ChallengeBook>, Gate, PeerId) {
    let peer = PeerId::random();
    let (entered_sender, entered) = mpsc::channel();
    let (release, release_receiver) = mpsc::channel();
    let verifier = Arc::new(GatedVerifier {
        real: CryptoIntroReadVerifier::new(&peer),
        entered: Mutex::new(entered_sender),
        release: Mutex::new(release_receiver),
    });
    let (service, book, clock) = service_on_clock(devices, verifier);
    (
        service,
        book,
        Gate {
            entered,
            release,
            clock,
        },
        peer,
    )
}

/// A different stranger every call: own prefix and own peer.
fn stranger(prefix: u32) -> Requester {
    Requester {
        source: SourceKeys::single_level(SourcePrefix::V4(prefix)),
        peer: PeerId::random(),
    }
}

/// A stranger reserves a ticket for (`account_id`, `DEVICE_ID`) and puts one blob.
fn put_one_blob(
    service: &IntroService,
    account_id: &[u8; ACCOUNT_ID_BYTES],
    prefix: u32,
) -> PutOutcome {
    put_blob(service, account_id, prefix, vec![0x5A; INTRO_BLOB_BYTES])
}

/// A stranger of `prefix` reserves a ticket for (`account_id`, `DEVICE_ID`) and
/// puts `blob`.
fn put_blob(
    service: &IntroService,
    account_id: &[u8; ACCOUNT_ID_BYTES],
    prefix: u32,
    blob: Vec<u8>,
) -> PutOutcome {
    let who = stranger(prefix);
    let ReserveOutcome::Ticket(ticket) = service.reserve(
        &ReserveIntro {
            account_id: *account_id,
            device_id: DEVICE_ID,
        },
        &who,
    ) else {
        return PutOutcome::Denied;
    };
    service
        .put(
            &PutIntro {
                account_id: *account_id,
                device_id: DEVICE_ID,
                ticket,
                blob,
            },
            &who,
        )
        .unwrap()
}

/// Runs `request` to the point where the verifier is entered, runs `meanwhile`
/// on this thread while the verify is held, then lets it finish.
fn read_while_verifying(
    service: &IntroService,
    gate: &Gate,
    request: &ReadIntro,
    reader: &PeerId,
    meanwhile: impl FnOnce(),
) -> ReadOutcome {
    thread::scope(|scope| {
        let read = scope.spawn(|| service.read(request, reader));
        gate.entered
            .recv_timeout(WAIT)
            .expect("the read never reached the verifier");
        meanwhile();
        gate.release.send(()).unwrap();
        read.join().unwrap().unwrap()
    })
}

#[test]
fn a_slow_verify_does_not_block_a_concurrent_reserve_and_put() {
    let (service, book, gate, peer) = gated_service(Arc::new(NoCustodians));
    let linking = Temporary::new();
    service.open_linking_queue(&linking.witness);
    let reader = PeerId::random();
    let request = read_request_signed(&book, &reader, &peer, &linking.id(), &honest(&linking));

    let mut put_during_verify = None;
    let outcome = read_while_verifying(&service, &gate, &request, &reader, || {
        // The verifier is held. A reserve and a put must still complete; the
        // worker reports on a channel so a blocked lock ends in a timeout.
        let (done, finished) = mpsc::channel();
        thread::scope(|scope| {
            scope.spawn(|| {
                done.send(put_one_blob(&service, &linking.id(), 7)).unwrap();
            });
            put_during_verify = finished.recv_timeout(WAIT).ok();
            // Always release the held verify, even if the put timed out, so
            // the blocked worker can finish and the scope can end.
            gate.release.send(()).unwrap();
        });
    });

    assert_eq!(
        put_during_verify,
        Some(PutOutcome::Stored),
        "reserve and put were blocked by a verify in progress"
    );
    // The read took its blobs after the second lock, so it sees the put.
    let ReadOutcome::Blobs(blobs) = outcome else {
        panic!("the honest read was denied");
    };
    assert_eq!(blobs.len(), 1);
}

#[test]
fn a_queue_closed_while_the_proof_is_verified_is_denied() {
    // The queue is opened by a real publish and closed by the linking expiry,
    // the only close left besides the `CloseLinking` handler.
    let (service, book, gate, peer) = gated_service(Arc::new(NoCustodians));
    let linking_service = LinkingService::new(LinkingParts {
        clock: gate.clock.clone(),
        challenges: book.clone(),
        intro: service.clone(),
        window: ReplayWindow::default(),
        mode: LinkingMode::Public,
        accounts: Arc::new(NoStoredAccounts),
        limits: LinkingLimits {
            publish_rate: PublishRate::default(),
            linking_reserve_bytes: 4 * 1024 * 1024,
            max_tracked_prefixes: 512,
        },
    });
    let linking = Temporary::new();
    assert_eq!(
        linking_service.publish(
            &linking.wire(),
            Some(SourceKeys::single_level(SourcePrefix::V4(1)))
        ),
        PublishOutcome::Applied
    );
    assert_eq!(put_one_blob(&service, &linking.id(), 1), PutOutcome::Stored);
    let reader = PeerId::random();
    let request = read_request_signed(&book, &reader, &peer, &linking.id(), &honest(&linking));

    let outcome = read_while_verifying(&service, &gate, &request, &reader, || {
        // Past the invitation window and the grace of 180 s (ADR 0025 2.6.3).
        gate.clock.advance(Duration::from_secs(181));
        linking_service.expire_due();
    });
    // The proof was valid for the key that was bound when it was checked.
    assert_eq!(outcome, ReadOutcome::Denied);
}

/// A custodian lookup whose key the test can revoke.
struct RevocableDevices {
    key: Mutex<Option<DeviceAuthPublicKey>>,
}

impl IntroDevices for RevocableDevices {
    fn custodian_key(
        &self,
        _account_id: &[u8; ACCOUNT_ID_BYTES],
        _device_id: u8,
    ) -> Result<Option<DeviceAuthPublicKey>, IntroPortError> {
        Ok(*self.key.lock().unwrap())
    }
}

#[test]
fn a_custodian_key_revoked_while_the_proof_is_verified_is_denied() {
    let account = Account::bob();
    let device = Device::new(DEVICE_ID);
    let signer = of_stored(&account, &device);
    let devices = Arc::new(RevocableDevices {
        key: Mutex::new(Some(device.public_key())),
    });
    let (service, book, gate, peer) = gated_service(devices.clone());
    assert_eq!(
        put_one_blob(&service, &account.account_id_bytes(), 1),
        PutOutcome::Stored
    );
    let reader = PeerId::random();

    // Control: nothing changes during the verify, the read is served.
    let request = read_request_signed(&book, &reader, &peer, &account.account_id_bytes(), &signer);
    let served = read_while_verifying(&service, &gate, &request, &reader, || {});
    assert!(matches!(served, ReadOutcome::Blobs(blobs) if blobs.len() == 1));

    // The device is revoked while the proof is checked.
    let request = read_request_signed(&book, &reader, &peer, &account.account_id_bytes(), &signer);
    let outcome = read_while_verifying(&service, &gate, &request, &reader, || {
        *devices.key.lock().unwrap() = None;
    });
    assert_eq!(outcome, ReadOutcome::Denied);
}

#[test]
fn a_custodian_key_rotated_to_another_key_while_the_proof_is_verified_is_denied() {
    // The second lock re-reads the owner and compares it with the key the proof
    // was checked against: a key that is present but different must be refused
    // as well as an absent one (data_path.rs `still_owner != Some(owner)`).
    let account = Account::bob();
    let device = Device::new(DEVICE_ID);
    let signer = of_stored(&account, &device);
    let devices = Arc::new(RevocableDevices {
        key: Mutex::new(Some(device.public_key())),
    });
    let (service, book, gate, peer) = gated_service(devices.clone());
    assert_eq!(
        put_one_blob(&service, &account.account_id_bytes(), 1),
        PutOutcome::Stored
    );
    let reader = PeerId::random();

    // Control: the same read with the same signer is served when nothing moves.
    let request = read_request_signed(&book, &reader, &peer, &account.account_id_bytes(), &signer);
    let served = read_while_verifying(&service, &gate, &request, &reader, || {});
    assert!(matches!(served, ReadOutcome::Blobs(blobs) if blobs.len() == 1));

    // The custodian record now names another key while the proof is checked.
    let request = read_request_signed(&book, &reader, &peer, &account.account_id_bytes(), &signer);
    let outcome = read_while_verifying(&service, &gate, &request, &reader, || {
        let rotated = Device::new(DEVICE_ID).public_key();
        assert_ne!(rotated, device.public_key());
        *devices.key.lock().unwrap() = Some(rotated);
    });
    assert_eq!(outcome, ReadOutcome::Denied);
}

// `ConfirmIntro`: signed by the custodian
// key of the node's join and nothing else, verified with the lock released, and
// nothing deleted or written on a refusal or when nothing named is held.

/// The real intro-confirm verifier, which also records the key of every call.
struct RecordingConfirmVerifier {
    real: CryptoIntroConfirmVerifier,
    keys_asked: Mutex<Vec<DeviceAuthPublicKey>>,
}

impl RecordingConfirmVerifier {
    fn of_node(peer: &PeerId) -> Arc<Self> {
        Arc::new(Self {
            real: CryptoIntroConfirmVerifier::new(peer),
            keys_asked: Mutex::new(Vec::new()),
        })
    }

    fn asked(&self) -> Vec<DeviceAuthPublicKey> {
        self.keys_asked.lock().unwrap().clone()
    }
}

impl IntroConfirmVerifier for RecordingConfirmVerifier {
    fn verifies(
        &self,
        key: &DeviceAuthPublicKey,
        queue: &IntroQueueKey,
        nonce: &ChallengeNonce,
        names: &IntroBlobNames,
        proof: &[u8; SIGNATURE_BYTES],
    ) -> bool {
        self.keys_asked.lock().unwrap().push(*key);
        self.real.verifies(key, queue, nonce, names, proof)
    }
}

/// An intro-confirm verifier that accepts every proof: only the owner rule can
/// refuse, so a queue the rule gives no owner must still be `DENIED`.
struct AcceptsEveryConfirm;

impl IntroConfirmVerifier for AcceptsEveryConfirm {
    fn verifies(
        &self,
        _key: &DeviceAuthPublicKey,
        _queue: &IntroQueueKey,
        _nonce: &ChallengeNonce,
        _names: &IntroBlobNames,
        _proof: &[u8; SIGNATURE_BYTES],
    ) -> bool {
        true
    }
}

/// A custodian lookup that names `key`, and from a chosen lookup on names no
/// key: a revoke at a chosen step of the confirm, without threads.
struct RevokedAfter {
    key: DeviceAuthPublicKey,
    lookups: Mutex<Lookups>,
}

struct Lookups {
    done: usize,
    with_key: usize,
}

impl RevokedAfter {
    fn new(key: DeviceAuthPublicKey) -> Arc<Self> {
        Arc::new(Self {
            key,
            lookups: Mutex::new(Lookups {
                done: 0,
                with_key: usize::MAX,
            }),
        })
    }

    /// The next `lookups` lookups name the key, the ones after it name none.
    fn revoke_after(&self, lookups: usize) {
        *self.lookups.lock().unwrap() = Lookups {
            done: 0,
            with_key: lookups,
        };
    }

    /// Every lookup names the key again.
    fn reinstate(&self) {
        self.revoke_after(usize::MAX);
    }
}

impl IntroDevices for RevokedAfter {
    fn custodian_key(
        &self,
        _account_id: &[u8; ACCOUNT_ID_BYTES],
        _device_id: u8,
    ) -> Result<Option<DeviceAuthPublicKey>, IntroPortError> {
        let mut lookups = self.lookups.lock().unwrap();
        lookups.done += 1;
        Ok((lookups.done <= lookups.with_key).then_some(self.key))
    }
}

/// The account, the device whose custodian this node is, the lookup the test
/// can revoke, and a service whose `ConfirmIntro` proofs are checked by
/// `verifier` over `store`.
struct Custodied {
    account: Account,
    device: Device,
    devices: Arc<RevokedAfter>,
    service: Arc<IntroService>,
    book: Arc<ChallengeBook>,
    clock: Arc<ManualClock>,
    peer: PeerId,
}

impl Custodied {
    fn new(peer: PeerId, verifier: Arc<dyn IntroConfirmVerifier>, store: IntroStore) -> Self {
        let device = Device::new(DEVICE_ID);
        let devices = RevokedAfter::new(device.public_key());
        let (service, book, clock) = service_from(
            devices.clone(),
            Arc::new(CryptoIntroReadVerifier::new(&peer)),
            verifier,
            store,
        );
        Self {
            account: Account::bob(),
            device,
            devices,
            service,
            book,
            clock,
            peer,
        }
    }

    fn in_memory(peer: PeerId, verifier: Arc<dyn IntroConfirmVerifier>) -> Self {
        Self::new(peer, verifier, IntroStore::open_in_memory().unwrap())
    }

    /// Puts `count` distinct blobs, each from its own stranger, and returns
    /// their names in the order stored.
    fn put_distinct(&self, count: usize) -> Vec<IntroBlobName> {
        (0..count)
            .map(|index| {
                let mut blob = vec![0x5A; INTRO_BLOB_BYTES];
                blob[..8].copy_from_slice(&u64::try_from(index).unwrap().to_be_bytes());
                let name = intro_blob_name(&blob);
                let prefix = u32::try_from(index).unwrap() + 1;
                assert_eq!(
                    put_blob(
                        &self.service,
                        &self.account.account_id_bytes(),
                        prefix,
                        blob
                    ),
                    PutOutcome::Stored
                );
                name
            })
            .collect()
    }

    /// A `ConfirmIntro` of `names` by `reader` on a fresh "intro read"
    /// challenge, signed by `signer` for this node.
    fn confirm_signed_by(
        &self,
        signer: &Device,
        reader: &PeerId,
        names: &[IntroBlobName],
    ) -> ConfirmIntro {
        let queue = intro_queue_key(&self.account.account_id_bytes(), DEVICE_ID);
        let nonce = self
            .book
            .issue(
                ChallengePurpose::IntroRead,
                queue.as_bytes(),
                &crate::common::asker(reader),
            )
            .unwrap();
        confirm_on_nonce(
            &self.peer,
            &self.account.account_id_bytes(),
            signer,
            names,
            nonce,
        )
    }

    /// The names of the blobs a read with the device's honest proof returns.
    fn held(&self) -> Vec<IntroBlobName> {
        let reader = PeerId::random();
        let signer = of_stored(&self.account, &self.device);
        let request = read_request_signed(
            &self.book,
            &reader,
            &self.peer,
            &self.account.account_id_bytes(),
            &signer,
        );
        let ReadOutcome::Blobs(blobs) = self.service.read(&request, &reader).unwrap() else {
            panic!("the honest read was denied");
        };
        blobs
            .iter()
            .map(|blob| intro_blob_name(&blob.bytes))
            .collect()
    }
}

/// `names` sorted into the one encoding the wire accepts.
fn sorted_names(names: &[IntroBlobName]) -> IntroBlobNames {
    let mut names = names.to_vec();
    names.sort_unstable();
    IntroBlobNames::new(names).unwrap()
}

/// A `ConfirmIntro` of `names` in (`account_id`, `DEVICE_ID`) on `nonce`, signed
/// by `signer` for the node `peer` over the bytes of `pigeon-proto`.
fn confirm_on_nonce(
    peer: &PeerId,
    account_id: &[u8; ACCOUNT_ID_BYTES],
    signer: &Device,
    names: &[IntroBlobName],
    nonce: ChallengeNonce,
) -> ConfirmIntro {
    let names = sorted_names(names);
    let queue = intro_queue_key(account_id, DEVICE_ID);
    let statement = node_bound_confirm_fields(&peer.to_bytes(), &queue, &nonce, &names).unwrap();
    ConfirmIntro {
        account_id: *account_id,
        device_id: DEVICE_ID,
        names,
        auth_proof: signer.sign(INTRO_CONFIRM_DOMAIN, &statement),
        challenge_nonce: nonce,
    }
}

#[test]
fn a_confirm_intro_by_the_custodian_key_deletes_only_the_named_blobs() {
    let peer = PeerId::random();
    let node = Custodied::in_memory(peer, RecordingConfirmVerifier::of_node(&peer));
    let names = node.put_distinct(3);
    let reader = PeerId::random();

    let request = node.confirm_signed_by(&node.device, &reader, &names[..2]);
    assert_eq!(
        node.service.confirm_intro(&request, &reader).unwrap(),
        ConfirmOutcome::Confirmed
    );
    assert_eq!(node.held(), names[2..]);
}

#[test]
fn a_confirm_intro_by_another_device_key_is_denied_and_deletes_nothing() {
    let peer = PeerId::random();
    let verifier = RecordingConfirmVerifier::of_node(&peer);
    let node = Custodied::in_memory(peer, verifier.clone());
    let names = node.put_distinct(2);
    let reader = PeerId::random();
    let other = Device::new(DEVICE_ID + 1);

    let request = node.confirm_signed_by(&other, &reader, &names);
    assert_eq!(
        node.service.confirm_intro(&request, &reader).unwrap(),
        ConfirmOutcome::Denied
    );
    // Checked once, against the custodian key, and refused.
    assert_eq!(verifier.asked(), [node.device.public_key()]);
    assert_eq!(node.held(), names);
}

#[test]
fn a_confirm_intro_for_another_node_is_denied() {
    let peer = PeerId::random();
    let node = Custodied::in_memory(peer, RecordingConfirmVerifier::of_node(&peer));
    let names = node.put_distinct(1);
    let reader = PeerId::random();
    let queue = intro_queue_key(&node.account.account_id_bytes(), DEVICE_ID);
    let nonce = node
        .book
        .issue(
            ChallengePurpose::IntroRead,
            queue.as_bytes(),
            &crate::common::asker(&reader),
        )
        .unwrap();
    let request = confirm_on_nonce(
        &PeerId::random(),
        &node.account.account_id_bytes(),
        &node.device,
        &names,
        nonce,
    );

    assert_eq!(
        node.service.confirm_intro(&request, &reader).unwrap(),
        ConfirmOutcome::Denied
    );
    assert_eq!(node.held(), names);
}

#[test]
fn a_spent_foreign_or_other_purpose_nonce_is_denied_before_any_verify() {
    let peer = PeerId::random();
    let verifier = RecordingConfirmVerifier::of_node(&peer);
    let node = Custodied::in_memory(peer, verifier.clone());
    let names = node.put_distinct(2);
    let reader = PeerId::random();

    // The reader's nonce sent by another peer: refused before the verify, and
    // left to the reader (`ChallengeBook::redeem`).
    let request = node.confirm_signed_by(&node.device, &reader, &names[..1]);
    assert_eq!(
        node.service
            .confirm_intro(&request, &PeerId::random())
            .unwrap(),
        ConfirmOutcome::Denied
    );
    // A nonce of the mailbox-read purpose for the same subject.
    let queue = intro_queue_key(&node.account.account_id_bytes(), DEVICE_ID);
    let nonce = node
        .book
        .issue(
            ChallengePurpose::MailboxRead,
            queue.as_bytes(),
            &crate::common::asker(&reader),
        )
        .unwrap();
    let other_purpose = confirm_on_nonce(
        &node.peer,
        &node.account.account_id_bytes(),
        &node.device,
        &names,
        nonce,
    );
    assert_eq!(
        node.service.confirm_intro(&other_purpose, &reader).unwrap(),
        ConfirmOutcome::Denied
    );
    assert_eq!(verifier.asked(), []);
    assert_eq!(node.held(), names);

    // The reader's own nonce applies once, then it is spent.
    assert_eq!(
        node.service.confirm_intro(&request, &reader).unwrap(),
        ConfirmOutcome::Confirmed
    );
    assert_eq!(
        node.service.confirm_intro(&request, &reader).unwrap(),
        ConfirmOutcome::Denied
    );
    assert_eq!(verifier.asked().len(), 1);
    assert_eq!(node.held(), names[1..]);
}

#[test]
fn a_device_revoked_after_the_verify_deletes_nothing() {
    let peer = PeerId::random();
    let node = Custodied::in_memory(peer, RecordingConfirmVerifier::of_node(&peer));
    let names = node.put_distinct(2);
    let reader = PeerId::random();

    // Lookup 1 is before the verify, lookup 2 before the window read and lookup
    // 3 before the delete: a revoke before either of the last two denies.
    for lookups_with_key in [1, 2] {
        node.devices.revoke_after(lookups_with_key);
        let request = node.confirm_signed_by(&node.device, &reader, &names);
        assert_eq!(
            node.service.confirm_intro(&request, &reader).unwrap(),
            ConfirmOutcome::Denied,
            "revoked after lookup {lookups_with_key}"
        );
        node.devices.reinstate();
        assert_eq!(
            node.held(),
            names,
            "revoked after lookup {lookups_with_key}"
        );
    }
    // Control: with the key at all three lookups, the confirm deletes.
    node.devices.revoke_after(3);
    let request = node.confirm_signed_by(&node.device, &reader, &names);
    assert_eq!(
        node.service.confirm_intro(&request, &reader).unwrap(),
        ConfirmOutcome::Confirmed
    );
    node.devices.reinstate();
    assert_eq!(node.held(), []);
}

#[test]
fn a_name_outside_the_oldest_read_window_deletes_nothing() {
    let peer = PeerId::random();
    let node = Custodied::in_memory(peer, RecordingConfirmVerifier::of_node(&peer));
    let names = node.put_distinct(MAX_GET_BLOBS + 1);
    let (window, newest) = names.split_at(MAX_GET_BLOBS);
    let reader = PeerId::random();

    // The newest blob is not in the oldest window: named alone, it stays.
    let request = node.confirm_signed_by(&node.device, &reader, newest);
    assert_eq!(
        node.service.confirm_intro(&request, &reader).unwrap(),
        ConfirmOutcome::Confirmed
    );
    // The window confirmed in full leaves exactly the newest blob.
    let request = node.confirm_signed_by(&node.device, &reader, window);
    assert_eq!(
        node.service.confirm_intro(&request, &reader).unwrap(),
        ConfirmOutcome::Confirmed
    );
    assert_eq!(node.held(), newest);
}

#[test]
fn a_confirm_intro_on_a_linking_queue_is_denied() {
    // Planted-bug control: the owner of a confirm is the custodian key
    // only. A verifier that accepts every proof leaves the owner rule as the
    // only refusal, so a linking binding taken as the owner would delete the
    // blob.
    let peer = PeerId::random();
    let (service, book, _clock) = service_from(
        Arc::new(NoCustodians),
        Arc::new(CryptoIntroReadVerifier::new(&peer)),
        Arc::new(AcceptsEveryConfirm),
        IntroStore::open_in_memory().unwrap(),
    );
    let linking = Temporary::new();
    service.open_linking_queue(&linking.witness);
    assert_eq!(put_one_blob(&service, &linking.id(), 1), PutOutcome::Stored);
    let reader = PeerId::random();
    let queue = intro_queue_key(&linking.id(), DEVICE_ID);
    let nonce = book
        .issue(
            ChallengePurpose::IntroRead,
            queue.as_bytes(),
            &crate::common::asker(&reader),
        )
        .unwrap();
    let request = confirm_on_nonce(
        &peer,
        &linking.id(),
        &Device::new(DEVICE_ID),
        &[intro_blob_name(&[0x5A; INTRO_BLOB_BYTES])],
        nonce,
    );

    assert_eq!(
        service.confirm_intro(&request, &reader).unwrap(),
        ConfirmOutcome::Denied
    );
    // The blob is still there for the temporary device's honest read.
    let read = read_request_signed(&book, &reader, &peer, &linking.id(), &honest(&linking));
    assert!(matches!(
        service.read(&read, &reader).unwrap(),
        ReadOutcome::Blobs(blobs) if blobs.len() == 1
    ));
}

#[test]
fn a_confirm_intro_on_a_linking_queue_never_asks_for_the_linking_key() {
    let peer = PeerId::random();
    let verifier = RecordingConfirmVerifier::of_node(&peer);
    let (service, book, _clock) = service_from(
        Arc::new(NoCustodians),
        Arc::new(CryptoIntroReadVerifier::new(&peer)),
        verifier.clone(),
        IntroStore::open_in_memory().unwrap(),
    );
    let linking = Temporary::new();
    service.open_linking_queue(&linking.witness);
    let reader = PeerId::random();
    let queue = intro_queue_key(&linking.id(), DEVICE_ID);
    let nonce = book
        .issue(
            ChallengePurpose::IntroRead,
            queue.as_bytes(),
            &crate::common::asker(&reader),
        )
        .unwrap();
    let request = confirm_on_nonce(
        &peer,
        &linking.id(),
        &Device::new(DEVICE_ID),
        &[intro_blob_name(&[0x5A; INTRO_BLOB_BYTES])],
        nonce,
    );

    assert_eq!(
        service.confirm_intro(&request, &reader).unwrap(),
        ConfirmOutcome::Denied
    );
    // One verify, against the stand-in key: never the temporary device key.
    let asked = verifier.asked();
    assert_eq!(asked.len(), 1);
    assert!(!asked.contains(&linking.device_key()));
}

/// The `PRAGMA data_version` that `witness`, a second connection to the intro
/// database, reads: it moves when another connection commits a change.
fn data_version(witness: &Connection) -> i64 {
    witness
        .query_row("PRAGMA data_version", [], |row| row.get(0))
        .unwrap()
}

fn intro_db(dir: &Path) -> PathBuf {
    dir.join("intro.db")
}

#[test]
fn an_intro_confirm_naming_nothing_held_writes_nothing() {
    // No expiry and no write when nothing named is in the window. The named
    // blob has expired: the window read leaves it out, and an expiry run by
    // the confirm would delete it, which the second connection would see.
    let dir = tempfile::tempdir().unwrap();
    let peer = PeerId::random();
    let node = Custodied::new(
        peer,
        RecordingConfirmVerifier::of_node(&peer),
        IntroStore::open(&intro_db(dir.path())).unwrap(),
    );
    let expired = node.put_distinct(1);
    node.clock.advance(Duration::from_hours(31 * 24));
    let witness = Connection::open(intro_db(dir.path())).unwrap();
    let before = data_version(&witness);
    let reader = PeerId::random();

    for names in [expired.as_slice(), &[IntroBlobName::new([0x4e; 32])]] {
        let request = node.confirm_signed_by(&node.device, &reader, names);
        assert_eq!(
            node.service.confirm_intro(&request, &reader).unwrap(),
            ConfirmOutcome::Confirmed
        );
    }
    assert_eq!(data_version(&witness), before);
    // Control: the witness sees a commit of the service.
    node.put_distinct(1);
    assert_ne!(data_version(&witness), before);
}
