// SPDX-License-Identifier: AGPL-3.0-only
//! Joining a network with a real profile and records really signed; only the nodes are doubles.

use std::{
    collections::BTreeMap,
    future::{Future, ready},
    sync::{Arc, Mutex, MutexGuard},
};

use pigeon_crypto::identity_records::device_list::DeviceSet;
use pigeon_platform::clock::SystemClock;
use pigeon_proto::{
    directory::{DirectoryRequest, DirectoryResponse, ErrorCode, RecordKind},
    member_file::MemberRecords,
};

use super::{JoinNetworkError, JoinedNetwork};
use crate::{
    NetworkUse,
    error::{SdkError, TransportError},
    identifiers::NetworkId,
    port::{DirectoryConnector, DirectoryNode, NetworkEntry, ViaClient},
    profile::{
        StoredNode, UnreachedReason,
        own_observation::tests::{Scene, device, key_larger_than, new_key},
        revocation_reach::tests::{TwoNetworks, all_wait, devices_of},
    },
    test_network::{fixed_peer_id, sdk_network},
};

const PUBLIC: &[u8] = b"public";
const FAMILY: &[u8] = b"family";

/// The records that a node holds of the account, and what it was sent.
#[derive(Default)]
struct Held {
    doc: Option<Vec<u8>>,
    list: Option<Vec<u8>>,
    /// The answer to the next publish, instead of taking the record.
    refuses: Option<DirectoryResponse>,
    published: Vec<Vec<u8>>,
    requests: usize,
}

#[derive(Clone, Default)]
struct Node(Arc<Mutex<Held>>);

impl Node {
    /// A node that holds the first records of the account of `scene`.
    fn of(scene: &Scene) -> Self {
        let node = Self::default();
        node.held().doc = Some(scene.identity_doc());
        node.held().list = Some(kept(scene).1);
        node
    }

    fn held(&self) -> MutexGuard<'_, Held> {
        self.0.lock().unwrap()
    }

    fn answer(&self, request: DirectoryRequest) -> DirectoryResponse {
        let mut held = self.held();
        held.requests += 1;
        let record = match request {
            DirectoryRequest::FetchRecord { kind, .. } => match kind {
                RecordKind::IdentityDoc => held.doc.clone(),
                RecordKind::DeviceList => held.list.clone(),
                RecordKind::Profile => None,
            },
            DirectoryRequest::PublishRecord {
                kind: RecordKind::IdentityDoc,
                record,
            } => {
                held.published.push(record.clone());
                if let Some(refusal) = held.refuses.take() {
                    return refusal;
                }
                held.doc = Some(record);
                return DirectoryResponse::PublishRecord { version: 0 };
            }
            other => panic!("the join asks nothing else: {other:?}"),
        };
        drop(held);
        record.map_or_else(
            || DirectoryResponse::error(ErrorCode::NotFound),
            |record| DirectoryResponse::FetchRecord { record },
        )
    }
}

impl DirectoryNode for Node {
    fn node_peer_id(&self) -> Vec<u8> {
        b"a node with records".to_vec()
    }

    fn request(
        &mut self,
        request: DirectoryRequest,
        _via: &ViaClient,
    ) -> impl Future<Output = Result<DirectoryResponse, TransportError>> + Send {
        ready(Ok(self.answer(request)))
    }
}

/// The nodes that can be reached, by address, and the addresses that were dialled.
#[derive(Default)]
struct Nodes {
    up: BTreeMap<String, Node>,
    dialled: Mutex<Vec<String>>,
}

impl Nodes {
    fn of(nodes: &[(u8, &Node)]) -> Self {
        let up = nodes.iter().map(|&(at, node)| (address(at), node.clone()));
        Self {
            up: up.collect(),
            dialled: Mutex::default(),
        }
    }

    fn dialled(&self) -> Vec<String> {
        self.dialled.lock().unwrap().clone()
    }
}

impl DirectoryConnector for Nodes {
    type Node = Node;

    fn connect_directory(
        &self,
        entry: NetworkEntry<'_>,
        address: &str,
    ) -> impl Future<Output = Result<Node, TransportError>> + Send {
        assert!(entry.network().is_public(), "nothing says the network");
        self.dialled.lock().unwrap().push(address.to_owned());
        let node = self.up.get(address).cloned();
        let no_route = || TransportError::connect(std::io::Error::other("no route"));
        ready(node.ok_or_else(no_route))
    }
}

fn address(index: u8) -> String {
    format!("/ip4/10.0.0.{index}/tcp/4001/p2p/{}", fixed_peer_id(index))
}

/// A profile of an account that lists the public network, with its first records.
fn alice() -> Scene {
    let scene = Scene::in_networks(&[PUBLIC]);
    scene.baseline();
    scene
}

/// The kept document and list.
fn kept(scene: &Scene) -> (Vec<u8>, Vec<u8>) {
    let records = scene.profile.kept_own_records().unwrap().unwrap();
    let list = records.device_list_bytes().to_vec();
    (records.identity_doc_bytes().to_vec(), list)
}

/// The version of the kept document and the networks it lists.
fn kept_doc(scene: &Scene) -> (u64, Vec<NetworkId>) {
    let records = scene.profile.kept_own_records().unwrap().unwrap();
    let networks = scene.profile.account_networks().unwrap();
    (records.identity_doc_crypto().version(), networks)
}

/// Joins [`FAMILY`] with the node at [`address`] `at`.
async fn join(scene: &Scene, nodes: &Nodes, at: u8) -> Result<JoinedNetwork, JoinNetworkError> {
    let family = sdk_network(FAMILY);
    let profile = &scene.profile;
    profile.join_network(nodes, &family, &address(at)).await
}

/// The error of a join that the profile, the node or the signature refused.
fn refusal(outcome: Result<JoinedNetwork, JoinNetworkError>) -> SdkError {
    match outcome {
        Err(JoinNetworkError::Sdk(error)) => error,
        other => panic!("another outcome: {other:?}"),
    }
}

fn records_of(joined: &JoinedNetwork) -> (Vec<u8>, Vec<u8>) {
    let records = MemberRecords::from_file(&joined.member_file).unwrap();
    (records.identity_doc.to_vec(), records.device_list.to_vec())
}

fn known_nodes(scene: &Scene) -> Vec<StoredNode> {
    let family = sdk_network(FAMILY);
    scene.profile.nodes_of_network(family.as_proto()).unwrap()
}

#[tokio::test]
async fn a_join_publishes_the_next_document_and_returns_the_kept_records() {
    let alice = alice();
    let node = Node::of(&alice);

    let joined = join(&alice, &Nodes::of(&[(1, &node)]), 1).await.unwrap();

    let both = vec![sdk_network(FAMILY), sdk_network(PUBLIC)];
    assert_eq!(kept_doc(&alice), (2, both));
    assert_eq!(records_of(&joined), kept(&alice));
    assert_eq!(node.held().published, [kept(&alice).0]);
    assert_eq!(*joined.account_id.as_crypto(), alice.account_id());
    assert_eq!(
        known_nodes(&alice),
        [StoredNode::from_text(&address(1)).unwrap()]
    );
}

#[tokio::test]
async fn a_second_join_signs_and_sends_nothing() {
    let alice = alice();
    let node = Node::of(&alice);
    let nodes = Nodes::of(&[(1, &node)]);
    let first = join(&alice, &nodes, 1).await.unwrap();

    let second = join(&alice, &nodes, 1).await.unwrap();

    assert_eq!(second, first);
    assert_eq!(node.held().published.len(), 1);
}

#[tokio::test]
async fn the_document_of_another_device_that_lists_the_network_is_taken_over() {
    let alice = alice();
    let node = Node::of(&alice);
    let sibling = alice.doc(5, &["family", "public", "work"]);
    node.held().doc = Some(sibling.clone());

    let joined = join(&alice, &Nodes::of(&[(1, &node)]), 1).await.unwrap();

    assert_eq!(records_of(&joined).0, sibling);
    assert_eq!(kept(&alice).0, sibling);
    assert_eq!(node.held().published, Vec::<Vec<u8>>::new());
}

#[tokio::test]
async fn the_file_carries_the_newer_list_that_the_node_serves() {
    let alice = alice();
    let node = Node::of(&alice);
    // As signed: a newer list keeps the version at which each key was added.
    let mut devices = devices_of(&alice, &kept(&alice).1);
    devices.add(device(2), new_key()).unwrap();
    let newer = alice.list(2, &devices);
    node.held().list = Some(newer.clone());

    let joined = join(&alice, &Nodes::of(&[(1, &node)]), 1).await.unwrap();

    assert_eq!(records_of(&joined).1, newer);
}

/// A version, a count of the entries and a count of the active devices that all differ.
#[tokio::test]
async fn the_version_and_the_active_devices_are_those_of_the_list_in_the_file() {
    let alice = alice();
    let node = Node::of(&alice);
    let mut devices = devices_of(&alice, &kept(&alice).1);
    let removed = new_key();
    devices.add(device(2), new_key()).unwrap();
    devices.add(device(3), removed).unwrap();
    devices.revoke(&removed).unwrap();
    let served = alice.list(5, &devices);
    node.held().list = Some(served.clone());

    let joined = join(&alice, &Nodes::of(&[(1, &node)]), 1).await.unwrap();

    assert_eq!(records_of(&joined).1, served);
    assert_eq!((joined.device_list_version, joined.active_devices), (5, 2));
}

#[tokio::test]
async fn a_served_list_that_this_device_does_not_follow_ends_the_join_before_a_signature() {
    let alice = alice();
    let node = Node::of(&alice);
    let same_version = alice.list(1, &alice.first_devices());
    node.held().list = Some(same_version);

    let refused = join(&alice, &Nodes::of(&[(1, &node)]), 1).await;

    assert!(
        matches!(refused, Err(JoinNetworkError::DeviceListNotCurrent)),
        "{refused:?}"
    );
    assert_eq!(kept_doc(&alice).0, 1);
    assert_eq!(node.held().published, Vec::<Vec<u8>>::new());
}

#[tokio::test]
async fn a_served_list_that_removes_this_device_ends_the_join() {
    let alice = alice();
    let node = Node::of(&alice);
    let mut devices = alice.first_devices();
    devices.add(device(2), new_key()).unwrap();
    devices.revoke(&alice.own_key()).unwrap();
    node.held().list = Some(alice.list(2, &devices));

    let refused = join(&alice, &Nodes::of(&[(1, &node)]), 1).await;

    assert_eq!(refusal(refused), SdkError::OwnDeviceRemoved);
    assert_eq!(kept_doc(&alice).0, 1);
}

/// The owner would let the revoked device in: the list to hand out must say what this device knows.
#[tokio::test]
async fn a_known_revocation_that_the_kept_list_does_not_say_ends_the_join_before_a_signature() {
    let account = TwoNetworks::new();
    let scene = &account.scene;
    let node = Node::of(scene);
    let revoking = scene.list(3, &account.devices_without(&[account.second]));
    scene.receive(&revoking).unwrap();
    assert_eq!(kept(scene).1, account.list, "it is known and not kept");
    let kept_before = scene.kept_doc();

    let refused = join_work(scene, &node).await;

    assert!(
        matches!(refused, Err(JoinNetworkError::DeviceListNotCurrent)),
        "{refused:?}"
    );
    assert_eq!(scene.kept_doc(), kept_before, "nothing was signed");
    assert_eq!(node.held().published, Vec::<Vec<u8>>::new());
}

/// The revocation is in the kept list, so the file says it, and another network still waits for
/// it: so does the new one, whose owner may bring an older file in.
#[tokio::test]
async fn a_network_joined_while_another_one_waits_for_a_revocation_waits_too() {
    let account = TwoNetworks::new();
    let scene = &account.scene;
    let revoking = scene.list(3, &account.devices_without(&[account.second]));
    let (account_id, keys) = (scene.account_id(), scene.keys());
    let profile = &scene.profile;
    profile
        .observe_served_own_list(&account_id, &keys, &revoking)
        .unwrap();

    let joined = join_work(scene, &Node::of(scene)).await.unwrap();

    assert_eq!(records_of(&joined).1, revoking);
    // The node of the public network serves the revocation: that one waits no more.
    let left = all_wait(&["family", "work"], UnreachedReason::NextCheck);
    assert_eq!(account.waiting(), left);
}

async fn join_work(scene: &Scene, node: &Node) -> Result<JoinedNetwork, JoinNetworkError> {
    let (nodes, work) = (Nodes::of(&[(1, node)]), sdk_network(b"work"));
    let profile = &scene.profile;
    profile.join_network(&nodes, &work, &address(1)).await
}

#[tokio::test]
async fn a_refused_document_is_sent_again_as_it_was_signed() {
    let alice = alice();
    let node = Node::of(&alice);
    let nodes = Nodes::of(&[(1, &node)]);
    node.held().refuses = Some(DirectoryResponse::error(ErrorCode::QuotaExceeded));

    let refused = join(&alice, &nodes, 1).await;

    let busy = TransportError::DirectoryRefused {
        code: ErrorCode::QuotaExceeded,
        current: None,
    };
    assert_eq!(refusal(refused), SdkError::Transport(busy));
    assert_eq!(known_nodes(&alice), []);
    let signed = kept(&alice).0;

    let joined = join(&alice, &nodes, 1).await.unwrap();

    assert_eq!(records_of(&joined).0, signed);
    assert_eq!(node.held().published, [signed.clone(), signed]);
}

#[tokio::test]
async fn a_node_that_lacks_a_record_of_the_account_gets_no_document() {
    let alice = alice();
    let lacks_all = Node::default();
    let lacks_the_doc = Node::of(&alice);
    lacks_the_doc.held().doc = None;
    for node in [lacks_all, lacks_the_doc] {
        let refused = join(&alice, &Nodes::of(&[(1, &node)]), 1).await;

        assert_eq!(refusal(refused), SdkError::OwnRecordsNotPublished);
        assert_eq!(kept_doc(&alice).0, 1);
        assert_eq!(node.held().published, Vec::<Vec<u8>>::new());
    }
}

#[tokio::test]
async fn a_served_document_that_does_not_verify_changes_nothing() {
    let alice = alice();
    let node = Node::of(&alice);
    let mut damaged = alice.doc(9, &["public"]);
    let last = damaged.len() - 1;
    damaged[last] ^= 1;
    node.held().doc = Some(damaged);

    let refused = join(&alice, &Nodes::of(&[(1, &node)]), 1).await;

    let refused = refusal(refused);
    assert!(matches!(refused, SdkError::PeerRecord(_)), "{refused:?}");
    assert_eq!(kept_doc(&alice).0, 1);
}

#[tokio::test]
async fn the_document_goes_to_the_node_of_the_account_and_the_named_node_hears_nothing() {
    let alice = alice();
    alice.profile.remember_node(&address(1));
    let (own, named) = (Node::of(&alice), Node::default());
    let nodes = Nodes::of(&[(1, &own), (2, &named)]);

    join(&alice, &nodes, 2).await.unwrap();

    assert_eq!(nodes.dialled(), [address(2), address(1)]);
    assert_eq!(own.held().published.len(), 1);
    assert_eq!(named.held().requests, 0);
    assert_eq!(
        known_nodes(&alice),
        [StoredNode::from_text(&address(2)).unwrap()]
    );
}

#[tokio::test]
async fn a_named_node_that_cannot_be_reached_ends_the_join_before_a_signature() {
    let alice = alice();
    alice.profile.remember_node(&address(1));
    let own = Node::of(&alice);

    let refused = join(&alice, &Nodes::of(&[(1, &own)]), 2).await;

    let refused = refusal(refused);
    assert!(matches!(refused, SdkError::Transport(_)), "{refused:?}");
    assert_eq!(own.held().requests, 0);
    assert_eq!(known_nodes(&alice), []);
}

#[tokio::test]
async fn a_join_that_cannot_be_made_dials_nobody() {
    let alice = alice();
    let nodes = Nodes::default();
    let profile = &alice.profile;

    let (public, family) = (NetworkId::public(), sdk_network(FAMILY));
    let public = profile.join_network(&nodes, &public, &address(1)).await;
    assert!(
        matches!(public, Err(JoinNetworkError::PublicNetwork)),
        "{public:?}"
    );
    let nowhere = profile.join_network(&nodes, &family, "nowhere").await;
    let invalid = SdkError::Transport(TransportError::InvalidAddress);
    assert_eq!(refusal(nowhere), invalid);
    let removed = Scene::in_networks(&[PUBLIC]);
    removed.remove_this_device();
    let refused = join(&removed, &nodes, 1).await;
    assert_eq!(refusal(refused), SdkError::OwnDeviceRemoved);

    assert_eq!(nodes.dialled(), Vec::<String>::new());
}

/// A larger key holds the id of this device: it may still send, but signs nothing for the account.
#[tokio::test]
async fn a_device_on_standby_joins_nothing() {
    let alice = alice();
    let mut holder = DeviceSet::new();
    holder
        .add(alice.own_id(), key_larger_than(&alice.own_key()))
        .unwrap();
    let devices = alice.first_devices().merge(&holder).unwrap();
    alice.keep_plain(&alice.list(2, &devices)).unwrap();
    let nodes = Nodes::default();

    let refused = join(&alice, &nodes, 1).await;

    assert_eq!(refusal(refused), SdkError::OwnKeyStandby);
    assert_eq!(nodes.dialled(), Vec::<String>::new());
}

#[tokio::test]
async fn a_join_leaves_a_network_whose_use_ended_out_of_use() {
    let alice = alice();
    let node = Node::of(&alice);
    let family = sdk_network(FAMILY);
    drop(alice.profile.use_for_tests(FAMILY));
    alice.profile.end_network(&family, false).unwrap();

    join(&alice, &Nodes::of(&[(1, &node)]), 1).await.unwrap();

    assert_eq!(kept_doc(&alice).1, [family.clone(), sdk_network(PUBLIC)]);
    assert!(matches!(
        alice.profile.use_of(&family),
        Err(SdkError::NetworkNotInUse)
    ));
    assert_eq!(
        alice.profile.use_network_again(&family, &SystemClock),
        Ok(NetworkUse::Again)
    );
}
