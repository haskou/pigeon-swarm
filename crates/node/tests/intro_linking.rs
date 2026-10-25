// SPDX-License-Identifier: AGPL-3.0-only
//! `ReadIntro` of a temporary linking queue with the production adapters and
//! real proofs (PS-582, ADR 0021 section 2.7 "Linking a device"): the proof is
//! checked from the 32 raw account bytes of the request, because a temporary
//! account has no stored `IdentityDoc`.
//!
//! The verification key is always the node's own record, the key the linking
//! queue is bound to; the request and the proof never name it. Every refusal
//! below is the same `DENIED`.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use common::{
    intro_node::{
        INTRO_BLOB_BYTES, IntroNode, denied, put_request, read_challenge_request, read_request,
        reserve_request,
    },
    raw_v1::RawClient,
    records::{Account, Device},
};
use libp2p::PeerId;
use pigeon_crypto::{
    device::DeviceId, device_auth::DeviceAuthPublicKey, intro_queue_key::intro_queue_key,
    intro_read_proof::IntroReadProof,
};
use pigeon_node::{
    challenge::{ChallengeBook, ChallengeLimits},
    intro::{
        IntroLimits, IntroPorts, IntroService, IntroSettings, IntroStore, ReadOutcome,
        adapters::{CryptoIntroQueueKeys, CryptoIntroReadVerifier},
        ports::{IntroDevices, IntroPortError, IntroReadVerifier},
    },
};
use pigeon_platform::clock::ManualClock;
use pigeon_proto::{
    challenge::ChallengeNonce,
    mailbox_v1::{
        ChallengePurpose, ChallengeRequest, ErrorCode, IntroQueueKey, IntroTicket, ReadIntro,
        Request, Response,
        limits::{ACCOUNT_ID_BYTES, SIGNATURE_BYTES},
    },
};

/// The device id the linking queues of these tests use.
const DEVICE_ID: u8 = 1;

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

/// A temporary linking account: an identity whose hash is the account id and
/// the device key of its temporary bundle. No `IdentityDoc`, no `DeviceList`,
/// no prekeys are ever published for it.
struct Temporary {
    account: Account,
    device: Device,
}

impl Temporary {
    fn new(account: Account) -> Self {
        Self {
            account,
            device: Device::new(DEVICE_ID),
        }
    }

    /// What the linking code (PS-024) does after it verified the bundle.
    fn open(&self, node: &IntroNode) {
        node.intro
            .open_linking_queue(&self.account.id(), DEVICE_ID, self.device.public_key());
    }

    /// A stranger leaves one blob in the queue.
    fn receive(&self, node: &IntroNode) {
        let stranger = PeerId::random();
        let ticket = ticket_of(node.handle(&stranger, &reserve_request(&self.account, DEVICE_ID)));
        assert_eq!(
            node.handle(
                &stranger,
                &put_request(&self.account, DEVICE_ID, ticket, 0x5A)
            ),
            Response::PutIntro
        );
    }
}

/// An intro read challenge for the queue of (`account`, `DEVICE_ID`) for `reader`.
fn challenge(node: &IntroNode, reader: &PeerId, account: &Account) -> ChallengeNonce {
    nonce_of(node.handle(
        reader,
        &read_challenge_request(account, &Device::new(DEVICE_ID)),
    ))
}

/// Reads the queue the account names with `proof_of`, a proof of `signer` for
/// `signed_account`, on a fresh challenge for the queue of `queue_account`.
fn read_as(
    node: &IntroNode,
    queue_account: &Account,
    signed_account: &Account,
    signer: &Device,
) -> Response {
    let reader = PeerId::random();
    let nonce = challenge(node, &reader, queue_account);
    let proof = signed_account.intro_read_proof(signer, DEVICE_ID, &node.peer, &nonce);
    node.handle(
        &reader,
        &read_request(queue_account, DEVICE_ID, proof, nonce),
    )
}

fn blob_count(response: &Response) -> usize {
    match response {
        Response::ReadIntro { blobs } => blobs.len(),
        other => panic!("no blobs: {other:?}"),
    }
}

#[test]
fn a_linking_queue_is_read_with_a_valid_proof_of_the_temporary_device_key() {
    let node = IntroNode::new(&[]);
    let linking = Temporary::new(Account::bob());
    linking.open(&node);
    linking.receive(&node);
    let response = read_as(&node, &linking.account, &linking.account, &linking.device);
    assert_eq!(
        response,
        Response::ReadIntro {
            blobs: vec![vec![0x5A; INTRO_BLOB_BYTES]]
        }
    );
}

#[test]
fn a_proof_by_another_key_is_denied_and_the_honest_one_is_not() {
    let node = IntroNode::new(&[]);
    let linking = Temporary::new(Account::bob());
    linking.open(&node);
    linking.receive(&node);
    // A self-consistent proof of a key the queue is not bound to: the key is
    // never taken from the proof.
    let attacker = Device::new(DEVICE_ID);
    assert_eq!(
        read_as(&node, &linking.account, &linking.account, &attacker),
        denied()
    );
    // Control: the refusal above was the key, not the setup.
    assert_eq!(
        blob_count(&read_as(
            &node,
            &linking.account,
            &linking.account,
            &linking.device
        )),
        1
    );
}

#[test]
fn a_proof_signed_for_other_account_bytes_is_denied() {
    let node = IntroNode::new(&[]);
    let linking = Temporary::new(Account::bob());
    linking.open(&node);
    linking.receive(&node);
    // The bound key signs for another account while the request names the
    // linking account.
    assert_eq!(
        read_as(&node, &linking.account, &Account::alice(), &linking.device),
        denied()
    );
}

#[test]
fn a_request_for_other_account_bytes_is_denied_even_with_the_bound_key() {
    let node = IntroNode::new(&[]);
    let linking = Temporary::new(Account::bob());
    linking.open(&node);
    linking.receive(&node);
    // The bound key signs for alice and the request names alice: alice has no
    // linking binding and no custodian record on this node.
    assert_eq!(
        read_as(&node, &Account::alice(), &Account::alice(), &linking.device),
        denied()
    );
}

#[test]
fn an_account_with_a_valid_self_signature_and_no_binding_is_denied() {
    let node = IntroNode::new(&[]);
    let unbound = Temporary::new(Account::alice());
    // Never opened: the proof verifies under its own key and is still refused,
    // because the node holds no record that names that key.
    assert_eq!(
        read_as(&node, &unbound.account, &unbound.account, &unbound.device),
        denied()
    );
}

#[test]
fn an_unbound_device_id_of_a_bound_account_is_denied() {
    let node = IntroNode::new(&[]);
    let linking = Temporary::new(Account::bob());
    linking.open(&node);
    let other_device_id = 2;
    let reader = PeerId::random();
    let queue = intro_queue_key(&linking.account.id(), other_device_id);
    let nonce = nonce_of(node.handle(
        &reader,
        &Request::Challenge(ChallengeRequest::IntroRead(queue)),
    ));
    let proof =
        linking
            .account
            .intro_read_proof(&linking.device, other_device_id, &node.peer, &nonce);
    assert_eq!(
        node.handle(
            &reader,
            &read_request(&linking.account, other_device_id, proof, nonce)
        ),
        denied()
    );
}

#[test]
fn a_closed_linking_queue_is_denied() {
    let node = IntroNode::new(&[]);
    let linking = Temporary::new(Account::bob());
    linking.open(&node);
    linking.receive(&node);
    node.intro
        .close_linking_queue(&linking.account.id(), DEVICE_ID)
        .unwrap();
    assert_eq!(
        read_as(&node, &linking.account, &linking.account, &linking.device),
        denied()
    );
}

#[test]
fn the_challenge_of_a_linking_read_is_single_use_for_this_peer_and_purpose() {
    let node = IntroNode::new(&[]);
    let linking = Temporary::new(Account::bob());
    linking.open(&node);
    linking.receive(&node);
    let (owner, thief) = (PeerId::random(), PeerId::random());
    let nonce = challenge(&node, &owner, &linking.account);
    let proof = linking
        .account
        .intro_read_proof(&linking.device, DEVICE_ID, &node.peer, &nonce);
    let request = read_request(&linking.account, DEVICE_ID, proof, nonce);
    // Another peer cannot use it and does not burn it.
    assert_eq!(node.handle(&thief, &request), denied());
    assert_eq!(blob_count(&node.handle(&owner, &request)), 1);
    // Replayed: spent.
    assert_eq!(node.handle(&owner, &request), denied());

    // A mailbox read challenge for the same 32 bytes is another purpose.
    let queue_bytes = *intro_queue_key(&linking.account.id(), DEVICE_ID).as_bytes();
    let mailbox_nonce = nonce_of(node.handle(
        &owner,
        &Request::Challenge(ChallengeRequest::MailboxRead(
            pigeon_proto::mailbox::MailboxId::new(queue_bytes),
        )),
    ));
    let proof =
        linking
            .account
            .intro_read_proof(&linking.device, DEVICE_ID, &node.peer, &mailbox_nonce);
    assert_eq!(
        node.handle(
            &owner,
            &read_request(&linking.account, DEVICE_ID, proof, mailbox_nonce)
        ),
        denied()
    );
}

#[test]
fn a_proof_for_another_node_is_denied() {
    let node = IntroNode::new(&[]);
    let linking = Temporary::new(Account::bob());
    linking.open(&node);
    let reader = PeerId::random();
    let nonce = challenge(&node, &reader, &linking.account);
    let proof =
        linking
            .account
            .intro_read_proof(&linking.device, DEVICE_ID, &PeerId::random(), &nonce);
    assert_eq!(
        node.handle(
            &reader,
            &read_request(&linking.account, DEVICE_ID, proof, nonce)
        ),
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
        account: account.id(),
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
            },
            clock.clone(),
        )
        .unwrap(),
    );
    let peer = PeerId::random();
    let service = IntroService::new(
        IntroLimits::new(IntroSettings {
            budget_bytes: 16 * 1024 * 1024,
            linking_reserve_bytes: 1024 * 1024,
            max_blobs_per_queue: 100,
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
            clock,
        },
    )
    .unwrap();

    let account = Account::bob();
    let device = Device::new(DEVICE_ID);
    let reader = PeerId::random();
    let queue = intro_queue_key(&account.id(), DEVICE_ID);
    let nonce = book
        .issue(ChallengePurpose::IntroRead, queue.as_bytes(), &reader)
        .unwrap();
    let request = ReadIntro {
        account_id: account.id(),
        device_id: DEVICE_ID,
        auth_proof: account.intro_read_proof(&device, DEVICE_ID, &peer, &nonce),
        challenge_nonce: nonce,
    };
    assert_eq!(
        service.read(&request, &reader).unwrap(),
        ReadOutcome::Denied
    );
}

// Constant work (SL-PS582 F2, PS-584): a queue with no owner key costs the same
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
) -> (IntroService, Arc<ChallengeBook>) {
    let clock = Arc::new(ManualClock::at_unix_secs(1_800_000_000));
    let book = Arc::new(
        ChallengeBook::new(
            ChallengeLimits {
                ttl: Duration::from_secs(30),
                max_outstanding: 100,
                max_per_peer: 100,
            },
            clock.clone(),
        )
        .unwrap(),
    );
    let service = IntroService::new(
        IntroLimits::new(IntroSettings {
            budget_bytes: 16 * 1024 * 1024,
            linking_reserve_bytes: 1024 * 1024,
            max_blobs_per_queue: 100,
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
            devices: Arc::new(NoCustodians),
            queue_keys: Arc::new(CryptoIntroQueueKeys),
            verifier,
            clock,
        },
    )
    .unwrap();
    (service, book)
}

/// A `ReadIntro` of (`account`, `DEVICE_ID`) by `reader` on a fresh challenge,
/// signed by `signer` for `peer`, the node the proof names.
fn read_request_signed(
    book: &ChallengeBook,
    reader: &PeerId,
    peer: &PeerId,
    account: &Account,
    signer: &Device,
) -> ReadIntro {
    let queue = intro_queue_key(&account.id(), DEVICE_ID);
    let nonce = book
        .issue(ChallengePurpose::IntroRead, queue.as_bytes(), reader)
        .unwrap();
    ReadIntro {
        account_id: account.id(),
        device_id: DEVICE_ID,
        auth_proof: account.intro_read_proof(signer, DEVICE_ID, peer, &nonce),
        challenge_nonce: nonce,
    }
}

fn counting_service() -> (
    IntroService,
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
    let (bound, unbound) = (Temporary::new(Account::alice()), Account::bob());
    service.open_linking_queue(&bound.account.id(), DEVICE_ID, bound.device.public_key());
    let reader = PeerId::random();
    let impostor = Device::new(DEVICE_ID);

    // Bound queue, proof of a key that is not the bound one.
    let bad = read_request_signed(&book, &reader, &peer, &bound.account, &impostor);
    assert_eq!(service.read(&bad, &reader).unwrap(), ReadOutcome::Denied);
    let after_bound = verifier.asked();
    assert_eq!(after_bound, [bound.device.public_key()]);

    // Unbound queue, proof of any key: one verify as well, against a key that
    // is not the bound one, and the same answer.
    let unknown = read_request_signed(&book, &reader, &peer, &unbound, &impostor);
    assert_eq!(
        service.read(&unknown, &reader).unwrap(),
        ReadOutcome::Denied
    );
    let after_unbound = verifier.asked();
    assert_eq!(after_unbound.len(), after_bound.len() + 1);
    let stand_in = after_unbound[1];
    assert_ne!(stand_in, bound.device.public_key());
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
        let request = read_request_signed(&book, &reader, &peer, &account, &signer);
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
    let request = read_request_signed(
        &book,
        &reader,
        &PeerId::random(),
        &Account::alice(),
        &Device::new(DEVICE_ID),
    );
    assert_eq!(
        service.read(&request, &reader).unwrap(),
        ReadOutcome::Denied
    );
}

#[test]
fn a_challenge_not_redeemed_is_refused_before_any_verify_on_either_queue() {
    let (service, book, verifier, peer) = counting_service();
    let bound = Temporary::new(Account::alice());
    service.open_linking_queue(&bound.account.id(), DEVICE_ID, bound.device.public_key());
    let reader = PeerId::random();
    for account in [&bound.account, &Account::bob()] {
        let request = read_request_signed(&book, &reader, &peer, account, &bound.device);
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
    let bound = Temporary::new(Account::alice());
    service.open_linking_queue(&bound.account.id(), DEVICE_ID, bound.device.public_key());
    let reader = PeerId::random();
    let request = read_request_signed(&book, &reader, &peer, &bound.account, &bound.device);
    assert_eq!(
        service.read(&request, &reader).unwrap(),
        ReadOutcome::Blobs(Vec::new())
    );
    assert_eq!(verifier.asked(), [bound.device.public_key()]);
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
    let linking = Temporary::new(Account::bob());
    linking.open(&node);
    linking.receive(&node);
    let served = node.serve().await;

    let mut client = RawClient::new();
    let node_peer = client.connect(&served.addr).await;
    let account = linking.account.id();
    let queue = intro_queue_key(&account, DEVICE_ID);
    let mut longer = account.to_vec();
    longer.push(0);
    for wrong in [&account[..31], &longer[..]] {
        let nonce = ask(&mut client, node_peer, &queue).await;
        let proof =
            linking
                .account
                .intro_read_proof(&linking.device, DEVICE_ID, &node_peer, &nonce);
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
    let proof = linking
        .account
        .intro_read_proof(&linking.device, DEVICE_ID, &node_peer, &nonce);
    let response = client
        .request(node_peer, raw_read_intro(&account, &proof, &nonce))
        .await
        .unwrap();
    assert_eq!(blob_count(&response), 1);
}
