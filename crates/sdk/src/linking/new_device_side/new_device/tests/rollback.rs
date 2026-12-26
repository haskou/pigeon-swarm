// SPDX-License-Identifier: AGPL-3.0-only
//! The floor of R3 at its caller (ADR 0011 section 2.6, R3; ADR 0014 section 2.9): the `DeviceList`
//! that the token of the confirmed reply carries is never older than the list the provisioning
//! carried. A node that serves an older list, even one the account really signed, is skipped like a
//! node that does not answer, and the token comes from the next node of the rotation; when every
//! node serves an older list there is no token, no key, no mailbox and no reply.
//!
//! The scene is the accepted provisioning of `tests` with the carried list at
//! version 2; the older list is the account's own first list (version 1), so
//! every list here is real and signed by the account's keys. Only the nodes
//! are scripted, and the reply runs through `send_reply`, the one caller of R3.
//!
//! Every node of the rotation is asked and the decision reads every answer
//! (ADR 0025 section 9.7): a fork of the carried list that one node serves
//! blocks the confirmed reply whatever the other node serves and in whichever
//! order the nodes are asked; nothing is made and the linking waits for a
//! retry.

use crate::scripted::ServesRecord;
use std::sync::Mutex;

use pigeon_crypto::{device::DeviceId, identity_records::device_list::VerifiedDeviceList, mothers};

use super::{
    super::{LinkingState, NodeAddresses, ReplyOutcome, Watch, WipeReason},
    Scene, scene,
    scripted::{CountingDrafter, ScriptedOwn, ScriptedOwnNodes},
};
use crate::{
    error::TransportError,
    linking::LinkingError,
    new_device_draft::{MemoryDrafter, ProfileEnvironment},
    port::{DirectoryConnector, NodeConnector},
    test_support::mesh::MeshOutbound,
};

/// The password the drafted device protects its profile with.
use crate::test_support::seed::NEW_DEVICE_PASSWORD as PASSWORD;

/// The directory node that the rotation of R3 asks first.
const FIRST_NODE: &str = "/ip4/127.0.0.1/tcp/3";

/// The directory node that the rotation asks next.
const NEXT_NODE: &str = "/ip4/127.0.0.1/tcp/4";

/// The addresses of the reply, with the two directory nodes in the order the
/// rotation asks them.
fn two_directories() -> NodeAddresses {
    NodeAddresses {
        own_node: crate::test_profile_net::ADDRESS_ONE.to_owned(),
        reply_node: "/ip4/127.0.0.1/tcp/2".to_owned(),
        directory_nodes: vec![FIRST_NODE.to_owned(), NEXT_NODE.to_owned()],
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
    type Node = ServesRecord;

    async fn connect_directory(
        &self,
        _entry: crate::port::NetworkEntry<'_>,
        address: &str,
    ) -> Result<ServesRecord, TransportError> {
        self.asked.lock().expect("lock").push(address.to_owned());
        self.served
            .iter()
            .find(|(at, _)| *at == address)
            .map(|(_, list)| ServesRecord(list.clone()))
            .ok_or(TransportError::TimedOut)
    }
}

impl NodeConnector for Directories<'_> {
    type Own = ScriptedOwn;
    type Outbound = MeshOutbound;

    async fn connect_own(
        &self,
        network: &crate::NetworkId,
        address: &str,
    ) -> Result<ScriptedOwn, TransportError> {
        self.nodes.connect_own(network, address).await
    }

    async fn connect_outbound(
        &self,
        entry: crate::port::NetworkEntry<'_>,
        address: &str,
    ) -> Result<MeshOutbound, TransportError> {
        self.nodes.connect_outbound(entry, address).await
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
    let carried = scene
        .linking
        .accepted()
        .expect("accepted")
        .device_list_crypto();
    assert_eq!(carried.version(), 2, "the carried list");
    scene.linking.confirm_account_number().expect("confirmed");
    (scene, first)
}

/// The `DeviceList` the account signs at `version` that revokes the key of the
/// initiator, the existing device of the scene.
fn revoking_the_initiator(scene: &Scene, version: u64) -> Vec<u8> {
    let existing = &scene.existing;
    let initiator = existing.device_public_key();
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
    let drafter = MemoryDrafter::new(PASSWORD, ProfileEnvironment::for_open())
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

/// Another `DeviceList` that the account signs at the version of the carried
/// one: the carried devices and one more, so the initiator stays active in it
/// and only the fork itself can stop the reply.
fn forking_the_carried_list(scene: &Scene) -> Vec<u8> {
    let existing = &scene.existing;
    let mut devices = existing.verified_list.devices().clone();
    devices
        .add(
            DeviceId::new(7).expect("device id"),
            mothers::device_auth_public_key(),
        )
        .expect("a free id");
    let fork = existing.signed_list(existing.verified_list.version(), &devices);
    assert_ne!(fork, existing.device_list, "a fork, not the carried list");
    fork
}

#[tokio::test]
async fn a_fork_from_the_first_node_is_not_hidden_by_the_carried_list_from_the_next() {
    let (mut scene, _) = Box::pin(carrying_the_second_list()).await;
    let fork = forking_the_carried_list(&scene);
    let carried = scene.existing.device_list.clone();
    let nodes = ScriptedOwnNodes::answering(Vec::new()).accepting_puts();
    let directories = Directories::serving(&nodes, fork, carried);
    let drafter = CountingDrafter::default();

    let outcome = scene
        .linking
        .send_reply(&directories, &drafter, &two_directories())
        .await;

    assert!(
        matches!(outcome, Err(LinkingError::DeviceListUnavailable)),
        "{outcome:?}"
    );
    assert_eq!(directories.asked(), [FIRST_NODE, NEXT_NODE]);
    assert_eq!(drafter.drafts(), 0, "no key is made");
    assert_eq!(nodes.own_dials(), 0, "no mailbox is registered");
    assert_eq!(nodes.outbound_dials(), 0, "no reply is put");
    assert_eq!(nodes.puts(), 0);
    assert_eq!(scene.linking.state(), LinkingState::Accepted);
    assert!(scene.linking.holds_secrets(), "kept for a retry");
}

#[tokio::test]
async fn a_fork_from_the_next_node_blocks_the_reply_that_the_first_node_would_confirm() {
    // The first node alone would confirm: the rotation still asks the next one,
    // and its fork stops the reply.
    let (mut scene, _) = Box::pin(carrying_the_second_list()).await;
    let fork = forking_the_carried_list(&scene);
    let carried = scene.existing.device_list.clone();
    let nodes = ScriptedOwnNodes::answering(Vec::new()).accepting_puts();
    let directories = Directories::serving(&nodes, carried, fork);
    let drafter = CountingDrafter::default();

    let outcome = scene
        .linking
        .send_reply(&directories, &drafter, &two_directories())
        .await;

    assert!(
        matches!(outcome, Err(LinkingError::DeviceListUnavailable)),
        "{outcome:?}"
    );
    assert_eq!(directories.asked(), [FIRST_NODE, NEXT_NODE]);
    assert_eq!(drafter.drafts(), 0, "no key is made");
    assert_eq!(nodes.own_dials(), 0, "no mailbox is registered");
    assert_eq!(nodes.outbound_dials(), 0, "no reply is put");
    assert_eq!(nodes.puts(), 0);
    assert_eq!(scene.linking.state(), LinkingState::Accepted);
    assert!(scene.linking.holds_secrets(), "kept for a retry");
}
