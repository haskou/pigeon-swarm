// SPDX-License-Identifier: AGPL-3.0-only
//! The networks of an account at one node, on a real profile in the networks "family" and
//! "public": the three states, where the addresses come from, and what is no answer.

use std::{
    future::{Future, ready},
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use super::{NetworkAtNode, NetworkStanding};
use crate::{
    error::{SdkError, TransportError},
    port::{AccessList, AccessSigner, DirectoryConnector, NetworkEntry},
    profile::{
        StoredNode,
        revocation_reach::tests::{PRIVATE, PUBLIC, TwoNetworks, net},
    },
    scripted::ScriptedNode,
    test_network::fixed_peer_id,
};

/// A node that gives one answer to the proof, and what it was asked.
struct Node {
    answer: Mutex<Option<Result<AccessList, TransportError>>>,
    asked: Mutex<Vec<(String, String)>>,
    /// The connections of another kind, which the view opens none of.
    connections: AtomicUsize,
}

impl Node {
    fn answering(answer: Result<AccessList, TransportError>) -> Self {
        Self {
            answer: Mutex::new(Some(answer)),
            asked: Mutex::default(),
            connections: AtomicUsize::new(0),
        }
    }

    fn listing(networks: &[&str], incomplete: bool) -> Self {
        let networks = networks.iter().map(|name| net(name)).collect();
        Self::answering(Ok(AccessList::new(networks, incomplete)))
    }
}

impl DirectoryConnector for Node {
    type Node = ScriptedNode;

    fn connect_directory(
        &self,
        _entry: NetworkEntry<'_>,
        _address: &str,
    ) -> impl Future<Output = Result<ScriptedNode, TransportError>> + Send {
        self.connections.fetch_add(1, Ordering::SeqCst);
        ready(Err(TransportError::TimedOut))
    }

    fn networks_of_account(
        &self,
        signer: AccessSigner<'_>,
        address: &str,
    ) -> impl Future<Output = Result<AccessList, TransportError>> + Send {
        let network = String::from_utf8(signer.network().as_bytes().to_vec()).unwrap();
        let mut asked = self.asked.lock().unwrap();
        asked.push((network, address.to_owned()));
        ready(self.answer.lock().unwrap().take().unwrap())
    }
}

fn address(index: u8) -> String {
    format!("/ip4/10.0.0.{index}/tcp/4001/p2p/{}", fixed_peer_id(index))
}

fn stored(index: u8) -> StoredNode {
    StoredNode::from_text(&address(index)).unwrap()
}

fn both(private: NetworkStanding, public: NetworkStanding) -> Vec<NetworkAtNode> {
    let at = |name, standing| NetworkAtNode {
        network: net(name),
        standing,
    };
    vec![at(PRIVATE, private), at(PUBLIC, public)]
}

fn not_available(reach: Vec<StoredNode>) -> NetworkStanding {
    NetworkStanding::NotAvailableFromThisNode { reach }
}

/// What `node`, at [`address`] 1, serves to the account.
async fn view(account: &TwoNetworks, node: &Node) -> Result<Vec<NetworkAtNode>, SdkError> {
    let profile = &account.scene.profile;
    profile.networks_at_node(node, &address(1)).await
}

#[tokio::test]
async fn a_listed_network_is_available_and_the_proof_is_made_for_the_public_network() {
    let account = TwoNetworks::new();
    let node = Node::listing(&[PRIVATE, PUBLIC], false);

    let seen = view(&account, &node).await.unwrap();

    let available = both(NetworkStanding::Available, NetworkStanding::Available);
    assert_eq!(seen, available);
    let asked = node.asked.lock().unwrap();
    assert_eq!(*asked, [(PUBLIC.to_owned(), address(1))]);
    assert_eq!(node.connections.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_network_that_the_node_leaves_out_is_not_available_there_with_the_known_nodes() {
    let account = TwoNetworks::new();
    let profile = &account.scene.profile;
    for index in [3, 2, 1] {
        let family = net(PRIVATE);
        let kept = profile.keep_node_of_network(family.as_proto(), stored(index));
        kept.unwrap();
    }

    let seen = view(&account, &Node::listing(&[PUBLIC], false)).await;

    let elsewhere = not_available(vec![stored(2), stored(3)]);
    assert_eq!(
        seen.unwrap(),
        both(elsewhere, NetworkStanding::Available),
        "the node that was asked is no other node"
    );
}

#[tokio::test]
async fn a_network_without_a_known_node_is_not_available_with_no_address() {
    let account = TwoNetworks::new();

    let seen = view(&account, &Node::listing(&[], false)).await.unwrap();

    let none = || not_available(Vec::new());
    assert_eq!(seen, both(none(), none()));
}

#[tokio::test]
async fn an_incomplete_list_says_nothing_about_what_it_leaves_out() {
    let account = TwoNetworks::new();

    let seen = view(&account, &Node::listing(&[PUBLIC], true)).await;

    let expected = both(NetworkStanding::NotKnown, NetworkStanding::Available);
    assert_eq!(seen.unwrap(), expected);
}

#[tokio::test]
async fn a_network_that_only_the_node_names_is_not_shown() {
    let account = TwoNetworks::new();

    let seen = view(&account, &Node::listing(&["other", PUBLIC], false)).await;

    let expected = both(not_available(Vec::new()), NetworkStanding::Available);
    assert_eq!(seen.unwrap(), expected);
}

#[tokio::test]
async fn a_node_that_gives_no_answer_leaves_every_network_not_known() {
    let account = TwoNetworks::new();
    let unreachable = TransportError::connect(std::io::Error::other("no route"));
    let failures = [
        unreachable,
        TransportError::TimedOut,
        TransportError::UnexpectedResponse,
    ];
    for failure in failures {
        let case = format!("{failure:?}");

        let seen = view(&account, &Node::answering(Err(failure))).await;

        let unknown = both(NetworkStanding::NotKnown, NetworkStanding::NotKnown);
        assert_eq!(seen.unwrap(), unknown, "{case}");
    }
}

/// A connector that cannot ask must not make a network look absent.
#[tokio::test]
async fn a_connector_that_cannot_ask_leaves_every_network_not_known() {
    let account = TwoNetworks::new();
    let profile = &account.scene.profile;
    let connector = crate::scripted::OneNode::answering(Vec::new());

    let seen = profile.networks_at_node(&connector, &address(1)).await;

    let unknown = both(NetworkStanding::NotKnown, NetworkStanding::NotKnown);
    assert_eq!(seen.unwrap(), unknown);
    assert_eq!(connector.connections(), 0);
}

#[tokio::test]
async fn an_address_that_is_none_is_an_error_of_the_caller() {
    let account = TwoNetworks::new();
    let node = Node::answering(Err(TransportError::InvalidAddress));

    let refused = view(&account, &node).await;

    let expected = SdkError::Transport(TransportError::InvalidAddress);
    assert_eq!(refused, Err(expected));
}

#[tokio::test]
async fn a_removed_device_asks_no_node() {
    let account = TwoNetworks::new();
    let scene = &account.scene;
    let mut devices = account.devices.clone();
    devices.revoke(&scene.own_key()).unwrap();
    scene.receive(&scene.list(3, &devices)).unwrap();
    let node = Node::listing(&[PRIVATE, PUBLIC], false);

    let refused = view(&account, &node).await;

    assert_eq!(refused, Err(SdkError::OwnDeviceRemoved));
    assert!(node.asked.lock().unwrap().is_empty());
}
