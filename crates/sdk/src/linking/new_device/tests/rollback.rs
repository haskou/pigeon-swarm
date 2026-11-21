// SPDX-License-Identifier: AGPL-3.0-only
//! The floor of R3 at its caller (ADR 0011 section 2.6, R3; ADR 0014 section
//! 2.9; card PS-1467, holder SL-HOLD-1467): the `DeviceList` that the token of
//! the confirmed reply carries is never older than the list the provisioning
//! carried. A node that serves an older list, even one the account really
//! signed, is skipped like a node that does not answer, and the token comes
//! from the next node of the rotation; when every node serves an older list
//! there is no token, no key, no mailbox and no reply.
//!
//! The scene is the accepted provisioning of `tests` with the carried list at
//! version 2; the older list is the account's own first list (version 1), so
//! every list here is real and signed by the account's keys. Only the nodes
//! are scripted, and the reply runs through `send_reply`, the one caller of R3.

use std::sync::Mutex;

use pigeon_crypto::identity_records::device_list::VerifiedDeviceList;
use pigeon_net::directory::{DirectoryRequest, DirectoryResponse};

use super::{
    super::{LinkingState, NodeAddresses, ReplyOutcome, Watch, WipeReason},
    Scene, scene,
    scripted::{AcceptingOutbound, CountingDrafter, ScriptedOwn, ScriptedOwnNodes},
};
use crate::{
    error::TransportError,
    linking::LinkingError,
    new_device_draft::{DraftEnvironment, MemoryDrafter},
    port::{DirectoryConnector, DirectoryNode, NodeConnector, ViaClient},
};

/// The password the drafted device protects its profile with.
const PASSWORD: &str = "a password for the new device";

/// The directory node that the rotation of R3 asks first.
const FIRST_NODE: &str = "/ip4/127.0.0.1/tcp/3";

/// The directory node that the rotation asks next.
const NEXT_NODE: &str = "/ip4/127.0.0.1/tcp/4";

/// The addresses of the reply, with the two directory nodes in the order the
/// rotation asks them.
fn two_directories() -> NodeAddresses {
    NodeAddresses {
        own_node: "/ip4/127.0.0.1/tcp/1".to_owned(),
        reply_node: "/ip4/127.0.0.1/tcp/2".to_owned(),
        directory_nodes: vec![FIRST_NODE.to_owned(), NEXT_NODE.to_owned()],
    }
}

/// A directory connection that serves one record to every request.
struct ServedList(Vec<u8>);

impl DirectoryNode for ServedList {
    fn node_peer_id(&self) -> Vec<u8> {
        Vec::new()
    }

    async fn request(
        &mut self,
        _request: DirectoryRequest,
        _via: &ViaClient,
    ) -> Result<DirectoryResponse, TransportError> {
        Ok(DirectoryResponse::FetchRecord {
            record: self.0.clone(),
        })
    }
}

/// The node set of the reply: the class U and class N nodes of a
/// `ScriptedOwnNodes`, and two directory nodes that each serve their own
/// `DeviceList` and record the order in which they were asked.
struct Directories<'a> {
    nodes: &'a ScriptedOwnNodes,
    served: [(&'static str, Vec<u8>); 2],
    asked: Mutex<Vec<String>>,
}

impl<'a> Directories<'a> {
    /// `FIRST_NODE` serves `first` and `NEXT_NODE` serves `next`.
    fn serving(nodes: &'a ScriptedOwnNodes, first: Vec<u8>, next: Vec<u8>) -> Self {
        Self {
            nodes,
            served: [(FIRST_NODE, first), (NEXT_NODE, next)],
            asked: Mutex::new(Vec::new()),
        }
    }

    /// The directory nodes asked so far, in order.
    fn asked(&self) -> Vec<String> {
        self.asked.lock().expect("lock").clone()
    }
}

impl DirectoryConnector for Directories<'_> {
    type Node = ServedList;

    async fn connect_directory(&self, address: &str) -> Result<ServedList, TransportError> {
        self.asked.lock().expect("lock").push(address.to_owned());
        self.served
            .iter()
            .find(|(at, _)| *at == address)
            .map(|(_, list)| ServedList(list.clone()))
            .ok_or(TransportError::TimedOut)
    }
}

impl NodeConnector for Directories<'_> {
    type Own = ScriptedOwn;
    type Outbound = AcceptingOutbound;

    async fn connect_own(&self, address: &str) -> Result<ScriptedOwn, TransportError> {
        self.nodes.connect_own(address).await
    }

    async fn connect_outbound(&self, address: &str) -> Result<AcceptingOutbound, TransportError> {
        self.nodes.connect_outbound(address).await
    }
}

/// A confirmed scene whose provisioning carries version 2 of the account's
/// `DeviceList`, with the first list the account signed (version 1): a real
/// list of the account, older than the carried one.
async fn carrying_the_second_list() -> (Scene, Vec<u8>) {
    let mut scene = scene().await;
    let existing = &scene.existing;
    let first = existing.device_list.clone();
    let second = existing.signed_list(2, existing.verified_list.devices());
    let verified = VerifiedDeviceList::verify(&second, existing.doc.keys(), None)
        .expect("the second list verifies");
    scene.existing.verified_list = verified;
    scene.existing.device_list = second;
    scene.provision_from(&scene.existing).await;
    assert_eq!(scene.linking.poll().await, Ok(Watch::Accepted));
    let carried = scene.linking.accepted().expect("accepted").device_list();
    assert_eq!(carried.version(), 2, "the carried list");
    scene.linking.confirm_safety_number().expect("confirmed");
    (scene, first)
}

/// The `DeviceList` the account signs at `version` that revokes the key of the
/// initiator, the existing device of the scene.
fn revoking_the_initiator(scene: &Scene, version: u64) -> Vec<u8> {
    let existing = &scene.existing;
    let initiator = existing.device_key.public_key().expect("public key");
    let mut devices = existing.verified_list.devices().clone();
    devices.revoke(&initiator).expect("revoked");
    existing.signed_list(version, &devices)
}

#[tokio::test]
async fn a_list_older_than_the_carried_one_is_skipped_and_the_next_node_gives_the_list() {
    let (mut scene, first) = Box::pin(carrying_the_second_list()).await;
    let carried = scene.existing.device_list.clone();
    let nodes = ScriptedOwnNodes::answering(Vec::new()).accepting_puts();
    let directories = Directories::serving(&nodes, first, carried);
    let drafter = MemoryDrafter::new(PASSWORD, DraftEnvironment::for_open())
        .expect("a password that can be set");

    let outcome = scene
        .linking
        .send_reply(&directories, &drafter, &two_directories())
        .await;

    assert_eq!(outcome, Ok(ReplyOutcome::Sent));
    assert_eq!(directories.asked(), [FIRST_NODE, NEXT_NODE]);
    assert_eq!(nodes.puts(), 1, "the reply is put once");
    assert_eq!(scene.linking.state(), LinkingState::Waiting);
}

#[tokio::test]
async fn an_older_list_cannot_hide_the_revocation_that_the_next_node_serves() {
    // The older list still lists the initiator as active: taken at R3, it would
    // let the reply go out. Skipped, the token comes from the next node, whose
    // newer list revokes the initiator, and the linking is wiped.
    let (mut scene, first) = Box::pin(carrying_the_second_list()).await;
    let revoking = revoking_the_initiator(&scene, 3);
    let nodes = ScriptedOwnNodes::answering(Vec::new()).accepting_puts();
    let directories = Directories::serving(&nodes, first, revoking);
    let drafter = CountingDrafter::default();

    let outcome = scene
        .linking
        .send_reply(&directories, &drafter, &two_directories())
        .await;

    assert_eq!(
        outcome,
        Ok(ReplyOutcome::Wiped(WipeReason::InitiatorNotActive))
    );
    assert_eq!(directories.asked(), [FIRST_NODE, NEXT_NODE]);
    assert_eq!(drafter.drafts(), 0, "no key is made");
    assert_eq!(nodes.own_dials(), 0, "no mailbox is registered");
    assert_eq!(nodes.outbound_dials(), 0, "no reply is put");
    assert_eq!(scene.linking.state(), LinkingState::Over);
    assert!(!scene.linking.holds_secrets());
}

#[tokio::test]
async fn every_node_serving_an_older_list_leaves_the_list_unavailable_and_sends_no_reply() {
    let (mut scene, first) = Box::pin(carrying_the_second_list()).await;
    let nodes = ScriptedOwnNodes::answering(Vec::new()).accepting_puts();
    let directories = Directories::serving(&nodes, first.clone(), first);
    let drafter = CountingDrafter::default();

    let outcome = scene
        .linking
        .send_reply(&directories, &drafter, &two_directories())
        .await;

    assert!(matches!(outcome, Err(LinkingError::DeviceListUnavailable)));
    assert_eq!(directories.asked(), [FIRST_NODE, NEXT_NODE]);
    assert_eq!(drafter.drafts(), 0, "no key is made");
    assert_eq!(nodes.own_dials(), 0, "no mailbox is registered");
    assert_eq!(nodes.outbound_dials(), 0, "no reply is put");
    assert_eq!(nodes.puts(), 0);
    assert_eq!(scene.linking.state(), LinkingState::Accepted);
    assert!(scene.linking.holds_secrets(), "kept for a retry");
}
