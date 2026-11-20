// SPDX-License-Identifier: AGPL-3.0-only
//! Adding a contact from a card (`Messenger::add_contact`): a real profile on a
//! `SQLCipher` file, accounts and records really signed, the safety number of
//! the real libsignal fingerprint. Only the nodes are scripted: each card node
//! serves the records its test gives it, and logs what it was asked.

use std::{
    collections::HashMap,
    future::Future,
    sync::{Arc, Mutex},
};

use pigeon_core::{account::Account, registration::network_ids};
use pigeon_crypto::{
    account::AccountId,
    device_auth::{DeviceAuthKey, DeviceAuthPublicKey},
    error::RecordError,
    identity_records::{
        AccountKeys, RecordSigner, device_list::DeviceSet, identity_doc::account_of_doc,
    },
    mailbox_key::MailboxKey,
    mailbox_registration::MailboxRegistration,
    mailbox_write_proof::PutSigner,
    registration_id::RegistrationId,
    safety_number::SafetyNumber,
    work_count,
};
use pigeon_net::directory::{DirectoryRequest, DirectoryResponse, RecordKind};
use pigeon_platform::clock::SystemClock;
use pigeon_proto::{
    identity_records::{IdentityDoc, RecordSignature, Signed},
    mailbox_id::MailboxId,
};

use super::*;
use crate::{
    error::TransportError,
    port::{DirectoryNode, OutboundNode, OwnMailboxNode, ViaClient},
    profile::{
        ContactTrust,
        own_observation::tests::{Scene, device},
    },
};

const BOB_SEED: &[u8; 64] = b"zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkjihgfedcba98";
const CAROL_SEED: &[u8; 64] = b"carolcarolcarolcarolcarolcarolcarolcarolcarolcarolcarolcarol0123";

const FETCH_IDENTITY_DOC: &str = "fetch identity doc";
const FETCH_DEVICE_LIST: &str = "fetch device list";

/// An account of the tests, with its first device.
struct Peer {
    account: Account,
    device_key: DeviceAuthKey,
}

impl Peer {
    fn new(seed: &[u8; 64]) -> Self {
        Self {
            account: Account::from_seed_bytes(seed, RegistrationId::generate()).unwrap(),
            device_key: DeviceAuthKey::generate_for_tests().unwrap(),
        }
    }

    fn account_id(&self) -> AccountId {
        self.account.account_id().unwrap()
    }

    /// The account's keys from its seed pair, as a safety number takes them.
    fn keys(&self) -> AccountKeys {
        self.account.keys().unwrap().clone()
    }

    fn signed<T>(&self, sign: impl FnOnce(&RecordSigner<'_>) -> T) -> T {
        let identity = self.account.identity().unwrap();
        let identity_pq = self.account.identity_pq().unwrap();
        sign(&RecordSigner::new(&identity, &identity_pq).unwrap())
    }

    fn identity_doc(&self) -> Vec<u8> {
        self.signed(|signer| {
            signer
                .identity_doc(1, network_ids(&[b"public".to_vec()]).unwrap())
                .unwrap()
        })
    }

    fn device_list(&self, version: u64, devices: &DeviceSet) -> Vec<u8> {
        self.signed(|signer| crate::test_signing::device_list(signer, version, devices).unwrap())
    }

    /// The first device alone.
    fn first_devices(&self) -> DeviceSet {
        let mut devices = DeviceSet::new();
        devices
            .add(
                self.account.device_id(),
                self.device_key.public_key().unwrap(),
            )
            .unwrap();
        devices
    }

    /// The first device and a second one with `second` as its key, revoked when
    /// `revoked`.
    fn with_second_device(&self, second: &DeviceAuthPublicKey, revoked: bool) -> DeviceSet {
        let mut devices = self.first_devices();
        devices.add(device(2), *second).unwrap();
        if revoked {
            devices.revoke(second).unwrap();
        }
        devices
    }

    /// The conflict records (mode (a), the test-only signer) of this account:
    /// its identity key with the ML-DSA-87 key of `other`, under this account,
    /// signed by both. Their keys name a third account (spec section 3.13.7).
    fn served_with_pq_key_of(&self, other: &Self) -> Served {
        let identity = self.account.identity().unwrap();
        let foreign_pq = other.account.identity_pq().unwrap();
        let victim = self.account.keys().unwrap();
        let networks = network_ids(&[b"public".to_vec()]).unwrap();
        Served {
            identity_doc: RecordSigner::conflicting_identity_doc_for_tests(
                &identity,
                victim,
                &foreign_pq,
                1,
                networks,
            )
            .unwrap(),
            device_list: RecordSigner::conflicting_device_list_for_tests(
                &identity,
                victim,
                &foreign_pq,
                1,
                &self.first_devices(),
            )
            .unwrap(),
        }
    }

    /// What a node serves for this account at `list_version`.
    fn served(&self, list_version: u64) -> Served {
        Served {
            identity_doc: self.identity_doc(),
            device_list: self.device_list(list_version, &self.first_devices()),
        }
    }

    fn card(&self, addresses: &[&str]) -> ContactCard {
        let addresses: Vec<String> = addresses
            .iter()
            .map(|address| (*address).to_owned())
            .collect();
        ContactCard::new(&self.account_id(), &addresses).unwrap()
    }
}

/// A node address no other test node has.
fn address(index: u8) -> String {
    format!(
        "/ip4/10.0.0.{index}/tcp/4001/p2p/{}",
        libp2p::PeerId::random()
    )
}

/// The two records a card node serves.
#[derive(Clone)]
struct Served {
    identity_doc: Vec<u8>,
    device_list: Vec<u8>,
}

/// What the nodes were asked: the directory connections in order, each request
/// with the address it went to, and how many connections of the two mailbox
/// classes were opened (a card is added with none).
#[derive(Default)]
struct Seen {
    directory_connections: Vec<String>,
    requests: Vec<(String, &'static str)>,
    mailbox_connections: usize,
}

/// A connector whose directory nodes serve the scripted records; an address with
/// no script does not answer.
#[derive(Default)]
struct Network {
    served: HashMap<String, Served>,
    seen: Arc<Mutex<Seen>>,
}

impl Network {
    fn serving(mut self, address: &str, served: Served) -> Self {
        self.served.insert(address.to_owned(), served);
        self
    }

    fn seen(&self) -> Arc<Mutex<Seen>> {
        Arc::clone(&self.seen)
    }
}

struct ServedNode {
    address: String,
    served: Served,
    seen: Arc<Mutex<Seen>>,
}

impl DirectoryNode for ServedNode {
    fn node_peer_id(&self) -> Vec<u8> {
        Vec::new()
    }

    fn request(
        &mut self,
        request: DirectoryRequest,
        _via: &ViaClient,
    ) -> impl Future<Output = Result<DirectoryResponse, TransportError>> + Send {
        let (asked, response) = match request {
            DirectoryRequest::FetchRecord {
                kind: RecordKind::IdentityDoc,
                ..
            } => (
                FETCH_IDENTITY_DOC,
                DirectoryResponse::FetchRecord {
                    record: self.served.identity_doc.clone(),
                },
            ),
            DirectoryRequest::FetchRecord {
                kind: RecordKind::DeviceList,
                ..
            } => (
                FETCH_DEVICE_LIST,
                DirectoryResponse::FetchRecord {
                    record: self.served.device_list.clone(),
                },
            ),
            _ => (
                "another request",
                DirectoryResponse::error(pigeon_net::directory::ErrorCode::Invalid),
            ),
        };
        self.seen
            .lock()
            .unwrap()
            .requests
            .push((self.address.clone(), asked));
        std::future::ready(Ok(response))
    }
}

impl DirectoryConnector for Network {
    type Node = ServedNode;

    fn connect_directory(
        &self,
        address: &str,
    ) -> impl Future<Output = Result<ServedNode, TransportError>> + Send {
        self.seen
            .lock()
            .unwrap()
            .directory_connections
            .push(address.to_owned());
        std::future::ready(self.served.get(address).map_or(
            Err(TransportError::TimedOut),
            |served| {
                Ok(ServedNode {
                    address: address.to_owned(),
                    served: served.clone(),
                    seen: Arc::clone(&self.seen),
                })
            },
        ))
    }
}

struct NoOwn;

struct NoOutbound;

impl OwnMailboxNode for NoOwn {
    fn register(
        &mut self,
        _record: &MailboxRegistration,
        _permit: crate::port::SendPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        std::future::ready(Err(TransportError::TimedOut))
    }

    fn fetch(
        &mut self,
        _mailbox_key: &MailboxKey,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + Send {
        std::future::ready(Err(TransportError::TimedOut))
    }

    fn confirm(
        &mut self,
        _mailbox_key: &MailboxKey,
        _confirm_ts_ms: u64,
        _digests: &pigeon_proto::mailbox_v1::MailboxBlobDigests,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        std::future::ready(Err(TransportError::TimedOut))
    }
}

impl OutboundNode for NoOutbound {
    fn put(
        &mut self,
        _mailbox: &MailboxId,
        _blob: Vec<u8>,
        _write_key: &dyn PutSigner,
        _timestamp_ms: u64,
        _permit: crate::port::PutPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        std::future::ready(Err(TransportError::TimedOut))
    }
}

crate::port::impl_no_intro_queue!(NoOutbound);

impl NodeConnector for Network {
    type Own = NoOwn;
    type Outbound = NoOutbound;

    fn connect_own(
        &self,
        _address: &str,
    ) -> impl Future<Output = Result<NoOwn, TransportError>> + Send {
        self.seen.lock().unwrap().mailbox_connections += 1;
        std::future::ready(Err(TransportError::TimedOut))
    }

    fn connect_outbound(
        &self,
        _address: &str,
    ) -> impl Future<Output = Result<NoOutbound, TransportError>> + Send {
        self.seen.lock().unwrap().mailbox_connections += 1;
        std::future::ready(Err(TransportError::TimedOut))
    }
}

/// The messenger of the device `scene` holds, over `network`.
fn messenger(network: Network, scene: &Scene) -> Messenger<'_, Network> {
    Messenger::new(network, &scene.profile, Arc::new(SystemClock)).unwrap()
}

/// A scene with the baseline of a created account: a device that can send.
fn device_of_an_account() -> Scene {
    let scene = Scene::new();
    scene.baseline();
    scene
}

/// The bytes one safety number hashes (the two fingerprint loops and the two
/// account ids), measured with the same work counter the tests below read.
fn hashed_bytes_of_one_safety_number() -> usize {
    let keys = Peer::new(BOB_SEED).keys();
    work_count::reset();
    SafetyNumber::between(&keys, &keys).unwrap();
    work_count::take().hashed_bytes
}

fn nothing_stored(scene: &Scene, peers: &[&Peer]) {
    for peer in peers {
        let account = peer.account_id();
        assert!(
            scene.profile.contact(&account).unwrap().is_none(),
            "no contact"
        );
        assert!(
            !scene.profile.is_correspondent(&account).unwrap(),
            "no correspondent"
        );
    }
}

#[tokio::test]
async fn adding_a_contact_from_a_card_stores_it_as_a_correspondent_and_returns_the_safety_number() {
    let scene = device_of_an_account();
    let bob = Peer::new(BOB_SEED);
    let node = address(1);
    let network = Network::default().serving(&node, bob.served(1));
    let messenger = messenger(network, &scene);
    let one_number = hashed_bytes_of_one_safety_number();
    work_count::reset();

    let added = messenger.add_contact(&bob.card(&[&node])).await.unwrap();

    let hashed = work_count::take().hashed_bytes;
    assert_eq!(added.account_id(), &bob.account_id());
    assert!(scene.profile.contact(&bob.account_id()).unwrap().is_some());
    assert!(scene.profile.is_correspondent(&bob.account_id()).unwrap());
    let expected = SafetyNumber::between(&scene.keys(), &bob.keys()).unwrap();
    assert_eq!(added.safety_number().digits(), expected.digits());
    let from_bobs_side = SafetyNumber::between(&bob.keys(), &scene.keys()).unwrap();
    assert_eq!(added.safety_number().digits(), from_bobs_side.digits());
    assert!(
        (one_number..2 * one_number).contains(&hashed),
        "exactly one safety number was computed: {hashed} bytes hashed"
    );
}

#[tokio::test]
async fn a_card_claiming_an_account_its_served_identity_doc_does_not_hash_to_stores_nothing() {
    let scene = device_of_an_account();
    let (carol_claimed, bob) = (Peer::new(CAROL_SEED), Peer::new(BOB_SEED));
    let node = address(1);
    // The node answers the claim of Carol with the records of Bob.
    let network = Network::default().serving(&node, bob.served(1));
    let messenger = messenger(network, &scene);
    let one_number = hashed_bytes_of_one_safety_number();
    work_count::reset();

    let added = messenger.add_contact(&carol_claimed.card(&[&node])).await;

    assert_eq!(
        added.err().map(|error| error.to_string()),
        Some(SdkError::PeerRecord(RecordError::WrongAccount).to_string())
    );
    nothing_stored(&scene, &[&carol_claimed, &bob]);
    assert!(
        work_count::take().hashed_bytes < one_number,
        "no safety number was computed for a card that proved nothing"
    );
}

/// The card claim is checked on the two keys of the served document before the
/// document or the account is used (SL-HOLD-PS1179-r2 T-C1', row H7): a node
/// that serves the claimed account's classical key with another PQ key under the
/// claimed account, or the consistent records of another account, is refused
/// with `WrongAccount` by the add and by the send's step 1, no list is asked for
/// and nothing is stored.
#[tokio::test]
async fn a_served_doc_whose_keys_do_not_hash_to_the_card_claim_is_refused() {
    let scene = device_of_an_account();
    let claimed = Peer::new(pigeon_crypto::mothers::provisioning_d());
    let other = Peer::new(pigeon_crypto::mothers::provisioning_e());
    let cases = [
        (
            "the claimed key with another pq key",
            claimed.served_with_pq_key_of(&other),
        ),
        ("the records of another account", other.served(1)),
    ];
    for (name, served) in cases {
        let named = account_of_doc(&served.identity_doc).unwrap();
        let node = address(1);
        let network = Network::default().serving(&node, served);
        let seen = network.seen();
        let messenger = messenger(network, &scene);
        let card = claimed.card(&[&node]);

        let added = messenger.add_contact(&card).await.err();
        let confirmed = messenger.confirm_senders(&card).await.err();

        for refused in [added, confirmed] {
            assert!(
                matches!(
                    refused,
                    Some(SdkError::PeerRecord(RecordError::WrongAccount))
                ),
                "{name}: {refused:?}"
            );
        }
        let asked: Vec<&str> = seen
            .lock()
            .unwrap()
            .requests
            .iter()
            .map(|(_, asked)| *asked)
            .collect();
        assert_eq!(
            asked, [FETCH_IDENTITY_DOC; 2],
            "{name}: nothing asked after the claim"
        );
        nothing_stored(&scene, &[&claimed, &other]);
        assert!(scene.profile.contact(&named).unwrap().is_none(), "{name}");
        assert!(!scene.profile.is_correspondent(&named).unwrap(), "{name}");
    }
}

#[tokio::test]
async fn a_card_whose_identity_doc_signature_does_not_verify_stores_nothing() {
    let scene = device_of_an_account();
    let bob = Peer::new(BOB_SEED);
    let mut served = bob.served(1);
    // The keys and so the account they name are intact: the answer passes the
    // claim check, and only the contact rules (a signature check) refuse it.
    let mut signed = Signed::<IdentityDoc>::decode(&served.identity_doc).unwrap();
    let mut classical = *signed.signature.classical();
    classical[0] ^= 1;
    signed.signature = RecordSignature::new(classical, Box::new(*signed.signature.post_quantum()));
    served.identity_doc = signed.encode().unwrap();
    let node = address(1);
    let messenger = messenger(Network::default().serving(&node, served), &scene);
    let one_number = hashed_bytes_of_one_safety_number();
    work_count::reset();

    let added = messenger.add_contact(&bob.card(&[&node])).await;

    assert!(
        matches!(added, Err(SdkError::PeerRecord(_))),
        "{:?}",
        added.err()
    );
    nothing_stored(&scene, &[&bob]);
    assert!(
        work_count::take().hashed_bytes < one_number,
        "no safety number is computed before the contact rules accept the records"
    );
}

#[tokio::test]
async fn a_card_of_this_own_account_stores_nothing() {
    let scene = device_of_an_account();
    let own_records = Served {
        identity_doc: scene.identity_doc(),
        device_list: scene.list(1, &scene.first_devices()),
    };
    let own_account = scene.account_id();
    let node = address(1);
    let own_card = ContactCard::new(&own_account, std::slice::from_ref(&node)).unwrap();
    let messenger = messenger(Network::default().serving(&node, own_records), &scene);

    let added = messenger.add_contact(&own_card).await;

    assert_eq!(added.err(), Some(SdkError::OwnListAsContactList));
    assert!(!scene.profile.is_correspondent(&own_account).unwrap());
}

#[tokio::test]
async fn a_removed_device_adds_no_contact_and_connects_to_no_node() {
    let scene = Scene::new();
    scene.remove_this_device();
    let bob = Peer::new(BOB_SEED);
    let node = address(1);
    let network = Network::default().serving(&node, bob.served(1));
    let seen = network.seen();
    let messenger = messenger(network, &scene);

    let added = messenger.add_contact(&bob.card(&[&node])).await;

    assert_eq!(added.err(), Some(SdkError::OwnDeviceRemoved));
    assert_eq!(
        seen.lock().unwrap().directory_connections,
        Vec::<String>::new()
    );
    nothing_stored(&scene, &[&bob]);
}

#[tokio::test]
async fn adding_a_contact_fetches_no_bundle_and_sends_nothing() {
    let scene = device_of_an_account();
    let bob = Peer::new(BOB_SEED);
    let node = address(1);
    let network = Network::default().serving(&node, bob.served(1));
    let seen = network.seen();
    let messenger = messenger(network, &scene);

    messenger.add_contact(&bob.card(&[&node])).await.unwrap();

    let seen = seen.lock().unwrap();
    assert_eq!(
        seen.requests,
        [
            (node.clone(), FETCH_IDENTITY_DOC),
            (node, FETCH_DEVICE_LIST),
        ]
    );
    assert_eq!(seen.mailbox_connections, 0);
}

#[tokio::test]
async fn adding_a_contact_keeps_a_revocation_that_only_one_card_node_serves() {
    let scene = device_of_an_account();
    let bob = Peer::new(BOB_SEED);
    let (mailbox_node, stale_node, revoking_node) = (address(1), address(2), address(3));
    let doc = bob.identity_doc();
    let second = DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap();
    // Bob's second device is listed by the node that answers first and revoked
    // by the node after it: dropping the second answer would keep it active.
    let stale = Served {
        identity_doc: doc.clone(),
        device_list: bob.device_list(1, &bob.with_second_device(&second, false)),
    };
    let revoking = Served {
        identity_doc: doc,
        device_list: bob.device_list(2, &bob.with_second_device(&second, true)),
    };
    let network = Network::default()
        .serving(&mailbox_node, bob.served(1))
        .serving(&stale_node, stale)
        .serving(&revoking_node, revoking);
    let seen = network.seen();
    let messenger = messenger(network, &scene);

    messenger
        .add_contact(&bob.card(&[&mailbox_node, &stale_node, &revoking_node]))
        .await
        .unwrap();

    let contact = scene.profile.contact(&bob.account_id()).unwrap().unwrap();
    assert_eq!(contact.device_list().version(), 2);
    assert!(contact.device_list().active_device(device(2)).is_none());
    assert_eq!(
        seen.lock().unwrap().directory_connections,
        [stale_node, revoking_node],
        "the node of the mailbox is not an intro node: it is not asked (rule C1)"
    );
}

#[tokio::test]
async fn a_node_that_serves_another_accounts_records_is_one_refused_answer() {
    let scene = device_of_an_account();
    let (bob, carol) = (Peer::new(BOB_SEED), Peer::new(CAROL_SEED));
    let (mailbox_node, lying_node, honest_node) = (address(1), address(2), address(3));
    let network = Network::default()
        .serving(&lying_node, carol.served(1))
        .serving(&honest_node, bob.served(1));
    let messenger = messenger(network, &scene);

    let added = messenger
        .add_contact(&bob.card(&[&mailbox_node, &lying_node, &honest_node]))
        .await
        .unwrap();

    assert_eq!(added.account_id(), &bob.account_id());
    assert!(scene.profile.is_correspondent(&bob.account_id()).unwrap());
    nothing_stored(&scene, &[&carol]);
}

#[tokio::test]
async fn a_card_none_of_whose_nodes_answers_stores_nothing() {
    let scene = device_of_an_account();
    let bob = Peer::new(BOB_SEED);
    let silent = address(1);
    let messenger = messenger(Network::default(), &scene);

    let added = messenger.add_contact(&bob.card(&[&silent])).await;

    assert_eq!(
        added.err(),
        Some(SdkError::Transport(TransportError::TimedOut))
    );
    nothing_stored(&scene, &[&bob]);
}

#[test]
fn a_received_first_message_computes_no_safety_number() {
    let scene = device_of_an_account();
    let bob = Peer::new(BOB_SEED);
    let served = bob.served(1);
    let one_number = hashed_bytes_of_one_safety_number();
    work_count::reset();

    // What a first message does with the records it carries: the contact rules
    // verify them and the profile stores the sender as a contact.
    scene
        .profile
        .accept_contact(&bob.account_id(), &served.identity_doc, &served.device_list)
        .unwrap();

    assert!(
        work_count::take().hashed_bytes < one_number,
        "a record received from outside costs no safety number (SL-HOLD-PS970 bound)"
    );
    assert!(!scene.profile.is_correspondent(&bob.account_id()).unwrap());
}

#[tokio::test]
async fn re_adding_a_verified_contact_reports_verified() {
    let scene = device_of_an_account();
    let bob = Peer::new(BOB_SEED);
    let node = address(1);
    let served = bob.served(1);
    let first = messenger(Network::default().serving(&node, served.clone()), &scene)
        .add_contact(&bob.card(&[&node]))
        .await
        .unwrap();
    assert_eq!(first.trust(), ContactTrust::default());
    let device = scene.profile.device_account().unwrap();
    scene
        .profile
        .verify_contact(
            &device,
            &bob.account_id(),
            &first.safety_number().to_string(),
        )
        .unwrap();

    let again = messenger(Network::default().serving(&node, served.clone()), &scene)
        .add_contact(&bob.card(&[&node]))
        .await
        .unwrap();

    assert!(again.trust().verified());
    assert!(!again.trust().changed());
}

#[tokio::test]
async fn re_adding_a_changed_contact_reports_changed() {
    let scene = device_of_an_account();
    let bob = Peer::new(BOB_SEED);
    let node = address(1);
    let served = bob.served(1);
    messenger(Network::default().serving(&node, served.clone()), &scene)
        .add_contact(&bob.card(&[&node]))
        .await
        .unwrap();
    let changed_key = *Peer::new(CAROL_SEED)
        .account
        .identity_pq()
        .unwrap()
        .public_key()
        .unwrap()
        .as_bytes();
    scene
        .profile
        .set_trust_state_for_tests(&bob.account_id(), true, Some(&changed_key), None);

    let again = messenger(Network::default().serving(&node, served.clone()), &scene)
        .add_contact(&bob.card(&[&node]))
        .await
        .unwrap();

    assert!(again.trust().verified());
    assert!(again.trust().changed());
}
